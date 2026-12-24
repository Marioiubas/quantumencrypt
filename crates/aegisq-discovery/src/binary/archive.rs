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
//! password. Symbolic-link entries are skipped, never resolved.

use super::Session;
use std::fmt::Display;
use std::io::{Cursor, Read};
use zip::unstable::read::ZipIterable;

/// Inflate this many bytes at a time between budget checks.
const CHUNK: usize = 64 * 1024;

/// An entry name longer than this is cut in labels.
pub(crate) const MAX_NAME_BYTES: usize = 512;

/// Warnings kept per archive (nested archives count their own); the rest are
/// summarised in one line, so a crafted archive cannot flood the report.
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

/// `archive!name`, with control characters in the name replaced by `?` and
/// the name cut at [`MAX_NAME_BYTES`].
pub(crate) fn member_label(archive: &str, raw_name: &[u8]) -> String {
    let name = String::from_utf8_lossy(raw_name);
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
        out.push(if c.is_control() { '?' } else { c });
    }
    out
}

/// Error text from the zip, tar or gzip reader, as one line of at most 160
/// bytes without control characters. The tar reader quotes header bytes, so
/// the bound is in bytes, not characters (a replacement character is three).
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
            Err(e) => return Err(Unread::Member(format!("skipped a member: {}", clean(e)))),
        };
        session.budget.charge_bytes(n as u64).map_err(|e| Unread::Archive(e.to_string()))?;
        let total = (out.len() + n) as u64;
        session.budget.check_ratio(compressed, total).map_err(|e| Unread::Member(e.to_string()))?;
        if out.is_empty() && chunk[..n].starts_with(b"PK\x03\x04") {
            // A nested archive is read like an artefact on disk.
            cap = limits.max_artefact_bytes;
        }
        if total > cap {
            return Err(Unread::Member(super::LimitExceeded::Size { limit: cap, size: total }.to_string()));
        }
        out.extend_from_slice(&chunk[..n]);
    }
}

/// Walk the zip archive `bytes`, labelled `archive`, and hand each member
/// read in full to `visit`. Reaching a cap, a corrupt member or an encrypted
/// one is a warning. `Err` means the bytes are not a readable zip archive
/// (nothing was visited).
pub(crate) fn walk_zip(
    archive: &str,
    bytes: &[u8],
    session: &mut Session,
    visit: &mut dyn FnMut(Member, &mut Session),
) -> Result<(), String> {
    let mut zip = ZipIterable::try_new(Cursor::new(bytes), zip::read::Config::default()).map_err(clean)?;
    let mut warnings = Warnings::default();
    let files = zip.files().map_err(clean)?;
    while let Some(entry) = files.next() {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                warnings.skip(session, archive, 1, format!("stopped: unreadable central directory entry: {}", clean(e)));
                break;
            }
        };
        if let Err(e) = session.budget.charge_entry() {
            warnings.skip(session, archive, 1, e);
            break;
        }
        if entry.is_dir() || entry.is_symlink() {
            continue;
        }
        let label = member_label(archive, entry.name_raw());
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
                warnings.skip(session, &label, 1, format!("skipped a member: {}", clean(e)));
                continue;
            }
        };
        match read_member(&mut reader, compressed, session) {
            Ok(bytes) => {
                drop(reader);
                visit(Member { label, bytes }, session);
            }
            Err(Unread::Member(why)) => warnings.skip(session, &label, 1, why),
            Err(Unread::Archive(why)) => {
                warnings.skip(session, archive, 1, why);
                break;
            }
        }
    }
    warnings.finish(session, archive);
    Ok(())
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
        let r = walk_zip("a.jar", bytes, session, &mut |m, _| seen.push((m.label, m.bytes.len())));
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
