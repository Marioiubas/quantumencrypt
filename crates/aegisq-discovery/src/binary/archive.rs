//! An in-memory walker over zip archives (JAR, WAR, EAR), bounded by
//! [`Limits`](super::Limits) (THREAT_MODEL T31).
//!
//! The archive's bytes are already in memory. The walker reads the central
//! directory one entry at a time (memory does not grow with the entry count,
//! but for a few words an entry) and inflates each member into a buffer,
//! charging the scan's [`Budget`](super::Budget) as it goes:
//! - every entry, directories included, is charged against the entry cap
//!   before it is looked at; past the cap the walk stops;
//! - every chunk inflated is charged against the scan's decompressed-byte cap
//!   (past it the walk stops) and checked against the 100:1 ratio of the
//!   member's declared compressed size (past it the member is skipped), so a
//!   bomb is abandoned while it inflates, not after;
//! - a member is read up to the text-member cap, or up to the artefact cap
//!   when its first bytes are a zip's or an executable's, or when it may be a
//!   zip behind a start script.
//!
//! Nothing is extracted. An entry's name is only ever a label in findings and
//! warnings (`app.jar!BOOT-INF/lib/x.jar!a/B.class`), with control characters
//! replaced and its length capped; it is never joined to a file-system path.
//! A `\` in it separates like a `/`, as the tools of Windows write and read it,
//! and it ends at a NUL byte, which is counted since not every reader does so.
//! Encrypted members are skipped: nothing is decrypted or tried with a
//! password.
//!
//! Which entries a zip has is a matter of the reader: Java, Python, Go and
//! `unzip` choose the end record and the directory in different ways, and
//! readers of streams (`ZipInputStream`) go by the local headers alone. So the
//! structure is read here, not by the `zip` crate, which gives one view. Every
//! directory that one of them follows is read ([`directories`]). An entry
//! with data under a directory's name or a symbolic link's mode is read as a
//! file (the link is not resolved, and is in the coverage of the scan as
//! `link-or-special`). An entry that has a second name, in a Unicode extra
//! field or in another directory, is read under one of them; where the other
//! leads to other rules (`names.rs`), it is counted. Every byte belongs to an entry, a
//! directory, an end record or a structure that ordinary writers put between
//! them, or it is counted as not analysed ([`count_the_rest`]): so are entries
//! no directory lists, entries whose two headers do not agree, compressed data
//! with more behind its end, and entries that share their bytes with another
//! (as in a zip bomb of overlapping files). Of the signing block of an APK the
//! certificates are read. Names, comments and extra fields
//! are searched for PEM headers only.

use super::names::NameRules;
use super::{elf_pe, Session};
use aegisq_core::Finding;
use flate2::bufread::DeflateDecoder;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;
use std::io::{self, Read};
use std::ops::Range;

/// Inflate this many bytes at a time between budget checks.
const CHUNK: usize = 64 * 1024;

/// An entry name longer than this is cut in labels, in the middle.
pub(crate) const MAX_NAME_BYTES: usize = 512;

/// A label is not longer than this, with what stands for the archives around
/// the member (a path on disk may be): every finding carries one, so that long
/// names three archives deep made gigabytes of report of a few kilobytes.
const MAX_LABEL_BYTES: usize = 1024;
/// What is left to a name in any case.
const MIN_NAME_BYTES: usize = 300;
/// How much of the end of a name is kept: the longest file name that a file
/// system takes.
const MAX_FILE_NAME_BYTES: usize = 255;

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
/// `?` and `/` for a backslash. A name longer than [`MAX_NAME_BYTES`], or than leaves the label within
/// [`MAX_LABEL_BYTES`], loses its middle: the file name and its extension say
/// which rules read the member. Of a name that holds a PEM header (a crafted
/// archive can give a file's content as a long name), only what comes before
/// the header is kept. See [`keeps_file_name`].
pub(crate) fn member_label(archive: &str, raw_name: &[u8]) -> String {
    let name = String::from_utf8_lossy(raw_name);
    let name = name.split_once("-----BEGIN ").map_or(name.clone(), |(before, _)| format!("{before}(PEM text)").into());
    // Some Windows tools write `app\\package.json`. The rules that go by a
    // file name see the same name as in a scan of the directory.
    let name = name.replace('\\', "/");
    let max = MAX_LABEL_BYTES.saturating_sub(archive.len()).clamp(MIN_NAME_BYTES, MAX_NAME_BYTES);
    let mut out = String::with_capacity(archive.len() + 4 + name.len().min(max));
    out.push_str(archive);
    out.push('!');
    let printable = |c: char| if unprintable(c) { '?' } else { c };
    if name.len() <= max {
        out.extend(name.chars().map(printable));
        return out;
    }
    let (mut head, mut tail) = (max - MAX_FILE_NAME_BYTES, name.len() - MAX_FILE_NAME_BYTES);
    while !name.is_char_boundary(head) {
        head -= 1;
    }
    while !name.is_char_boundary(tail) {
        tail += 1;
    }
    out.extend(name[..head].chars().map(printable));
    out.push_str("...");
    out.extend(name[tail..].chars().map(printable));
    out
}

/// Whether [`member_label`] keeps the file name of a member, so that the rules
/// that go by names see it.
pub(crate) fn keeps_file_name(raw_name: &[u8]) -> bool {
    let name = String::from_utf8_lossy(raw_name);
    let file = name.rsplit(['/', '\\']).next().unwrap_or_default();
    file.len() <= MAX_FILE_NAME_BYTES && !name.contains("-----BEGIN ")
}

/// `raw_name` up to its first NUL byte, and whether there was one.
pub(crate) fn before_nul(raw_name: &[u8]) -> (&[u8], bool) {
    let end = raw_name.iter().position(|&b| b == 0);
    (&raw_name[..end.unwrap_or(raw_name.len())], end.is_some())
}

/// The warning for a member whose name holds a NUL byte: `unzip`, Python and
/// GNU tar end the name there, and with it goes what they take for the
/// extension; Go and Java do not.
pub(crate) const NUL_IN_NAME: &str = "a name with a NUL byte, read as what comes before it: some readers see another name";

/// The warning for the members that are left when [`Session::full`] is set.
pub(crate) const NOT_NEEDED: &str = "more members were not analysed: the artefact is at its cap on findings";

/// The warning for a member whose file name is not kept.
pub(crate) const NAME_NOT_KEPT: &str = "a name that is not kept in full: rules that go by file names may not have applied";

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

fn u16_at(b: &[u8], at: usize) -> Option<usize> {
    b.get(at..at.checked_add(2)?).map(|b| usize::from(u16::from_le_bytes([b[0], b[1]])))
}

fn u32_at(b: &[u8], at: usize) -> Option<u64> {
    b.get(at..at.checked_add(4)?).map(|b| u64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]])))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    b.get(at..at.checked_add(8)?).and_then(|b| b.try_into().ok()).map(u64::from_le_bytes)
}

fn starts_at(b: &[u8], at: usize, magic: &[u8; 4]) -> bool {
    b.get(at..).is_some_and(|b| b.starts_with(magic))
}

/// `JM`, version 1.0: all that a JMOD file of the JDK has before the zip.
pub(crate) const JMOD: &[u8; 4] = b"JM\x01\0";

const LOCAL: &[u8; 4] = b"PK\x03\x04";
const CENTRAL: &[u8; 4] = b"PK\x01\x02";
const END: &[u8; 4] = b"PK\x05\x06";
/// The length of an end record without its comment.
const END_LEN: usize = 22;
/// How far before the end of a file an end record is looked for: the longest
/// comment, and a little more, as `unzip` does (66,000 bytes).
const END_WINDOW: usize = 66_000 + END_LEN;

/// The data of each extra field `id` in a header's extra fields.
fn extra_fields(mut extra: &[u8], id: usize) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        let (this, len) = (u16_at(extra, 0)?, u16_at(extra, 2)?);
        let data = extra.get(4..4 + len)?;
        extra = &extra[4 + len..];
        Some((this, data))
    })
    .filter(move |(this, _)| *this == id)
    .map(|(_, data)| data)
}

/// An entry as one of its two headers, central or local, describes it.
#[derive(Clone, Copy)]
struct Header<'a> {
    flags: usize,
    method: usize,
    crc: u64,
    compressed: u64,
    size: u64,
    name: &'a [u8],
    extra: &'a [u8],
    /// Of a central header: where the local one is, before the archive's
    /// own offset in the file is added.
    offset: u64,
    /// Of a central header: the entry is a symbolic link by its Unix mode.
    symbolic: bool,
    /// The end of the header.
    end: usize,
}

impl<'a> Header<'a> {
    fn central(b: &'a [u8], at: usize) -> Option<Header<'a>> {
        starts_at(b, at, CENTRAL).then_some(())?;
        let (name, extra, comment) = (u16_at(b, at + 28)?, u16_at(b, at + 30)?, u16_at(b, at + 32)?);
        // `unzip` takes what there is of a name, an extra field or a comment
        // that is longer than the directory.
        let names = b.get(at + 46..)?;
        let (name, rest) = names.split_at(name.min(names.len()));
        let end = (at + 46 + name.len() + extra + comment).min(b.len());
        let mut h = Header::fields(b, at + 8, name, &rest[..extra.min(rest.len())], end)?;
        h.offset = u32_at(b, at + 42)?;
        // Written on Unix or macOS: the high half of the attributes is a mode.
        h.symbolic = matches!(b.get(at + 5), Some(3 | 19)) && u16_at(b, at + 40).is_some_and(|mode| mode & 0xf000 == 0xa000);
        h.zip64(true);
        Some(h)
    }

    fn local(b: &'a [u8], at: usize) -> Option<Header<'a>> {
        starts_at(b, at, LOCAL).then_some(())?;
        let (name, extra) = (u16_at(b, at + 26)?, u16_at(b, at + 28)?);
        let names = at + 30;
        let end = names + name + extra;
        b.get(..end)?;
        let mut h = Header::fields(b, at + 6, &b[names..names + name], &b[names + name..end], end)?;
        h.zip64(false);
        Some(h)
    }

    /// The fields from the flags to the sizes, which both headers share.
    fn fields(b: &'a [u8], at: usize, name: &'a [u8], extra: &'a [u8], end: usize) -> Option<Header<'a>> {
        Some(Header {
            flags: u16_at(b, at)?,
            method: u16_at(b, at + 2)?,
            crc: u32_at(b, at + 8)?,
            compressed: u32_at(b, at + 12)?,
            size: u32_at(b, at + 16)?,
            name,
            extra,
            offset: 0,
            symbolic: false,
            end,
        })
    }

    /// Take from the zip64 extra field what the 32-bit fields leave to it.
    fn zip64(&mut self, central: bool) {
        const MAX: u64 = u32::MAX as u64;
        let mut wide = extra_fields(self.extra, 1).next().unwrap_or_default();
        let mut take = |field: &mut u64| {
            if let Some(v) = (*field == MAX).then(|| u64_at(wide, 0)).flatten() {
                *field = v;
                wide = &wide[8..];
            }
        };
        take(&mut self.size);
        take(&mut self.compressed);
        if central {
            take(&mut self.offset);
        }
    }

    fn encrypted(&self) -> bool {
        self.flags & 1 != 0
    }

    /// The names that Info-ZIP Unicode Path fields give, which some readers
    /// take in place of the plain one: `unzip` that of the first field, also
    /// of version 0, and Python that of the last. An empty one is no name.
    fn other_names(&self) -> impl Iterator<Item = &'a [u8]> + use<'a> {
        let plain = self.name;
        let mut crc = None;
        extra_fields(self.extra, 0x7075)
            .filter(move |f| f.first().is_some_and(|&v| v <= 1) && u32_at(f, 1) == Some(*crc.get_or_insert_with(|| crc32(plain))))
            .map(|field| &field[5..])
            .filter(move |name| !name.is_empty() && *name != plain)
    }

    /// Whether a reader takes the entry for the same: under every name, and
    /// encrypted or not.
    fn same_name(&self, other: &Header) -> bool {
        self.name == other.name && self.encrypted() == other.encrypted() && self.other_names().eq(other.other_names())
    }
}

fn crc32(bytes: &[u8]) -> u64 {
    let mut crc = flate2::Crc::new();
    crc.update(bytes);
    u64::from(crc.sum())
}

/// A run of central headers that some reader takes for the archive's
/// directory.
struct Directory {
    /// From the first header to the end of the last one.
    headers: Range<usize>,
    /// Where the archive starts in the file, by the offsets it gives.
    base: i128,
    /// The first local header the entries point at.
    first: Option<usize>,
    /// The end record, without its comment.
    end: usize,
    /// The zip64 end record that names this directory.
    wide_end: Option<usize>,
    /// Only a comment that fits exactly makes a reader take the end record.
    by_comment: bool,
}

impl Directory {
    fn local(&self, header: &Header) -> Option<usize> {
        usize::try_from(self.base.checked_add(i128::from(header.offset))?).ok()
    }

    /// The part of the file that the archive takes, comment aside.
    fn extent(&self) -> Range<usize> {
        self.first.unwrap_or(self.headers.start).min(self.headers.start)..self.end + END_LEN
    }
}

/// The directories that the end record at `end` can name: the one that ends
/// where the record starts, by the size it gives (Java, Python, `unzip`), the
/// one at the very offset it gives (Go), and the same for a zip64 record,
/// which Python always follows and Java only when both agree.
fn directories_of(bytes: &[u8], end: usize) -> Vec<Directory> {
    let mut out: Vec<Directory> = Vec::new();
    let mut add = |size: u64, offset: u64, limit: usize, wide_end: Option<usize>| {
        let before = usize::try_from(size).ok().and_then(|size| limit.checked_sub(size));
        for start in [before, usize::try_from(offset).ok()].into_iter().flatten().filter(|&at| at < limit) {
            let base = start as i128 - i128::from(offset);
            if out.iter().any(|d| d.headers.start == start && d.base == base) {
                continue;
            }
            let mut d = Directory { headers: start..start, base, first: None, end, wide_end, by_comment: false };
            // All the headers there are, whatever number the record gives.
            while let Some(h) = Header::central(&bytes[..limit], d.headers.end) {
                d.headers.end = h.end;
                if let Some(at) = d.local(&h).filter(|&at| starts_at(bytes, at, LOCAL)) {
                    d.first = Some(d.first.map_or(at, |first| first.min(at)));
                }
            }
            if !d.headers.is_empty() {
                out.push(d);
            }
        }
    };
    if let Some(locator) = end.checked_sub(20).filter(|&at| starts_at(bytes, at, b"PK\x06\x07")) {
        const WIDE_LEN: usize = 56;
        let given = u64_at(bytes, locator + 8).and_then(|at| usize::try_from(at).ok());
        let is_record = |at: &usize| at.checked_add(WIDE_LEN).is_some_and(|e| e <= locator) && starts_at(bytes, *at, b"PK\x06\x06");
        let mut records: Vec<usize> = [given, locator.checked_sub(WIDE_LEN)].into_iter().flatten().filter(is_record).collect();
        records.dedup();
        if records.is_empty() {
            // Behind a prefix and with data of its own, it is at neither place.
            let from = locator.saturating_sub(1024);
            records.extend((from..locator).rev().find(is_record));
        }
        for at in records {
            if let (Some(size), Some(offset)) = (u64_at(bytes, at + 40), u64_at(bytes, at + 48)) {
                add(size, offset, at, Some(at));
            }
        }
    }
    if let (Some(size), Some(offset)) = (u32_at(bytes, end + 12), u32_at(bytes, end + 16)) {
        add(size, offset, end, None);
    }
    out
}

/// The directories of `bytes` that some reader follows. They look for the end
/// record backwards from the end of the file, and take the last signature
/// (Python, `unzip`), the last one with a directory where it says (Java, for
/// `ZipFile`), or the last one whose comment ends where the file does (`java
/// -jar`). In an ordinary archive these are the same record. What a record
/// says of disks and of the number of entries is not asked: not all look.
fn directories(bytes: &[u8]) -> Vec<Directory> {
    let mut out = Vec::new();
    let Some(last) = bytes.len().checked_sub(END_LEN) else { return out };
    let mut first = true;
    for end in (bytes.len().saturating_sub(END_WINDOW)..=last).rev().filter(|&at| starts_at(bytes, at, END)) {
        let fits = u16_at(bytes, end + 20).is_some_and(|comment| end + END_LEN + comment == bytes.len());
        let unseen = out.is_empty();
        if first || unseen || fits {
            let mut found = directories_of(bytes, end);
            let valid = !found.is_empty();
            found.iter_mut().for_each(|d| d.by_comment = !first && !unseen);
            out.append(&mut found);
            if fits && valid {
                break;
            }
        }
        first = false;
    }
    out
}

/// Whether a reader finds a zip archive in `bytes`, whatever they start with:
/// a JAR behind a start script, an executable, or the magic of any other
/// format, with or without data after it, which Java, Python and `unzip` read.
pub(crate) fn holds_zip(bytes: &[u8]) -> bool {
    !directories(bytes).is_empty()
}

/// How much of the end of a file [`may_end_as_zip`] is to see.
pub(crate) const TAIL: usize = END_WINDOW;

/// Whether the end of a file, the last [`TAIL`] bytes of `tail`, has the
/// signature of an end record, so that it is worth reading the file to see if
/// it holds a zip.
pub(crate) fn may_end_as_zip(tail: &[u8]) -> bool {
    tail[tail.len().saturating_sub(TAIL)..].windows(4).any(|w| w == END)
}

/// As [`holds_zip`], for a tar whose members at `members` (in order) are read
/// for themselves: a zip that lies inside one of them does not count.
pub(crate) fn holds_zip_outside(bytes: &[u8], members: &[Range<usize>]) -> bool {
    directories(bytes).iter().any(|d| {
        let extent = d.extent();
        let holder = members[..members.partition_point(|m| m.start <= extent.start)].last();
        d.by_comment || holder.is_none_or(|m| m.end < extent.end)
    })
}

/// What is known of the bytes of a zip archive: those that its entries take,
/// each from its local header to the end of its data, and those of its
/// directories and end records.
#[derive(Default)]
struct Taken<'a>(BTreeMap<usize, Part<'a>>);

struct Part<'a> {
    end: usize,
    /// Of an entry: where its data starts, and what its header says of it.
    entry: Option<Entry<'a>>,
}

struct Entry<'a> {
    data: usize,
    directory: usize,
    header: Header<'a>,
}

impl Taken<'_> {
    /// Whether another part has some of `range`.
    fn overlaps(&self, range: &Range<usize>) -> bool {
        self.0.range(..range.end).next_back().is_some_and(|(&at, part)| part.end > range.start && at < range.end)
    }

    /// Take the bytes of a directory or an end record; they may be listed
    /// more than once.
    fn structure(&mut self, range: Range<usize>) {
        let part = self.0.entry(range.start).or_insert(Part { end: range.end, entry: None });
        part.end = part.end.max(range.end);
    }

    /// Whether the bytes at `range` are a member's data: they are read as the
    /// member.
    fn is_data(&self, range: &Range<usize>) -> bool {
        self.0
            .range(..=range.start)
            .next_back()
            .is_some_and(|(_, part)| part.end >= range.end && part.entry.as_ref().is_some_and(|e| e.data <= range.start))
    }
}

/// How many local headers there are in `bytes`: a signature, and after it a
/// known method and a name that fits, so that a program which only holds the
/// signature as a constant does not count.
fn local_headers(bytes: &[u8]) -> usize {
    let mut n = 0;
    let mut rest = bytes;
    while let Some(at) = rest.windows(4).position(|w| w == LOCAL) {
        rest = &rest[at..];
        let named = u16_at(rest, 26).is_some_and(|name| name > 0 && 30 + name <= rest.len());
        n += usize::from(named && u16_at(rest, 8).is_some_and(|method| method < 100));
        rest = &rest[4..];
    }
    n
}

/// `gap`, which follows the entry `e`, without the entry's data descriptor:
/// an optional signature, the checksum and both sizes in 4 or 8 bytes each.
fn after_descriptor<'a>(gap: &'a [u8], e: &Entry) -> &'a [u8] {
    let body = gap.strip_prefix(b"PK\x07\x08").unwrap_or(gap);
    if u32_at(body, 0) != Some(e.header.crc) {
        return gap;
    }
    if u64_at(body, 4) == Some(e.header.compressed) && u64_at(body, 12) == Some(e.header.size) {
        return &body[20..];
    }
    if u32_at(body, 4) == Some(e.header.compressed) && u32_at(body, 8) == Some(e.header.size) {
        return &body[12..];
    }
    gap
}

/// `gap` without the entries at its start that have no name and no data:
/// the Android Gradle plugin fills what a removed entry leaves with them.
fn after_fillers(mut gap: &[u8]) -> &[u8] {
    while let Some(h) = Header::local(gap, 0) {
        if !h.name.is_empty() || (h.compressed, h.size) != (0, 0) || h.extra.iter().any(|&b| b != 0) {
            break;
        }
        gap = &gap[h.end..];
    }
    gap
}

/// What an APK Signing Block holds.
#[derive(Default)]
struct ApkSignature<'a> {
    /// Each once: the signatures of several schemes have the same.
    certificates: BTreeSet<&'a [u8]>,
    /// Signatures and other parts that are not read.
    unread: usize,
}

impl<'a> ApkSignature<'a> {
    fn add(&mut self, other: ApkSignature<'a>) {
        self.certificates.extend(other.certificates);
        self.unread += other.unread;
    }
}

/// The APK Signing Block (Android's signature scheme v2 and later) at the end
/// of `gap`, which ends where the directory starts, and what comes before it.
/// It has its length at both ends, a magic, and pairs of an identifier and a
/// value in between. Of a signature the certificates are taken. What the
/// Android Gradle plugin and Google Play add for themselves (a list of
/// dependencies, encrypted for Google, and metadata of the store) says nothing
/// of the app's cryptography; any other pair is counted. What a signature holds
/// beside the certificates is not: the digests, the signatures, and the
/// attributes, where version 3 keeps earlier certificates of an app whose key
/// was replaced. Those are usually in the version 2 signature as well.
fn apk_signature(gap: &[u8]) -> Option<(&[u8], ApkSignature<'_>)> {
    const PADDING: u64 = 0x4272_6577;
    // v2, v3 and v3.1.
    const SIGNATURES: [u64; 3] = [0x7109_871a, 0xf053_68c0, 0x1b93_ad61];
    const OF_THE_STORE: [u64; 2] = [0x504b_4453, 0x2146_444e];
    let end = gap.len().checked_sub(24).filter(|&at| &gap[at + 8..] == b"APK Sig Block 42")?;
    let size = u64_at(gap, end)?;
    let start = gap.len().checked_sub(usize::try_from(size).ok()?.checked_add(8)?)?;
    if u64_at(gap, start) != Some(size) || start + 8 > end {
        return None;
    }
    let mut out = ApkSignature::default();
    let mut pairs = &gap[start + 8..end];
    while !pairs.is_empty() {
        let len = u64_at(pairs, 0).and_then(|n| usize::try_from(n).ok()).filter(|&n| n >= 4)?;
        let pair = pairs.get(8..8usize.checked_add(len)?)?;
        pairs = &pairs[8 + len..];
        let (id, value) = (u32_at(pair, 0)?, &pair[4..]);
        let read = if SIGNATURES.contains(&id) {
            signer_certificates(value, &mut out.certificates).is_some()
        } else {
            OF_THE_STORE.contains(&id) || (id == PADDING && value.iter().all(|&b| b == 0))
        };
        out.unread += usize::from(!read);
    }
    Some((&gap[..start], out))
}

/// Take the certificates out of the value of a signature: signers, each with
/// signed data, whose second part, after the digests, is the certificates. All
/// of these have their length in front, in 4 bytes. `None`: it is not so, or a
/// signer has no certificate.
fn signer_certificates<'a>(value: &'a [u8], out: &mut BTreeSet<&'a [u8]>) -> Option<()> {
    fn part<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
        let len = usize::try_from(u32_at(rest, 0)?).ok()?;
        let part = rest.get(4..len.checked_add(4)?)?;
        *rest = &rest[4 + len..];
        Some(part)
    }
    let mut rest = value;
    let mut signers = part(&mut rest).filter(|signers| !signers.is_empty() && rest.is_empty())?;
    while !signers.is_empty() {
        let mut signer = part(&mut signers)?;
        let mut signed = part(&mut signer)?;
        let _digests = part(&mut signed)?;
        let mut certificates = part(&mut signed).filter(|c| !c.is_empty())?;
        while !certificates.is_empty() {
            out.insert(part(&mut certificates)?);
        }
    }
    Some(())
}

/// Where `central` and the entry's local header do not say the same. Readers
/// go by one or the other, so that one of them sees something else than what
/// is read here. Sizes of zero in a local header mean that they follow the
/// data.
fn disagreement(central: &Header, local: &Header) -> Option<&'static str> {
    let same_name =
        |a: &[u8], b: &[u8]| a.len() == b.len() && a.iter().zip(b).all(|(a, b)| a == b || (b"/\\".contains(a) && b"/\\".contains(b)));
    let differ = |local: u64, central: u64| local != 0 && local != central;
    if central.method != local.method {
        Some("its two headers name different compression methods")
    } else if differ(local.compressed, central.compressed) || differ(local.size, central.size) {
        Some("its two headers give different sizes")
    } else if central.encrypted() != local.encrypted() {
        Some("only one of its two headers says that it is encrypted")
    } else if !same_name(central.name, local.name) {
        Some("its two headers give different names")
    } else if [central, local].iter().any(|h| has_another_name(h)) {
        Some("its Unicode name is another name")
    } else {
        None
    }
}

/// Whether a Unicode name of the entry is another one than its plain name, and
/// not the same in other characters: writers escape in the plain name what it
/// cannot hold (`#U00e9`), or write it in the code page of a system. The rules
/// go by the plain name, so the two must lead to the same ones in any case.
fn has_another_name(h: &Header) -> bool {
    // No writer gives more than one.
    const MAX_NAMES: usize = 4;
    let base = |name: &[u8]| name.rsplit(|b| b"/\\".contains(b)).next().unwrap_or_default().to_ascii_lowercase();
    let rules = |name: &[u8]| NameRules::of(&String::from_utf8_lossy(name).replace('\\', "/"));
    let plain = base(h.name);
    let whole = plain.is_ascii() && !plain.windows(2).any(|w| w == b"#u");
    h.other_names().enumerate().any(|(i, other)| {
        i >= MAX_NAMES || other.contains(&0) || (whole && base(other) != plain) || rules(other) != rules(before_nul(h.name).0)
    })
}

/// Inflate or copy one member, charging the scan's budget chunk by chunk.
/// Returns the member, and how many bytes of `data` its decoder did not use.
fn read_member(data: &[u8], method: usize, session: &mut Session) -> Result<(Vec<u8>, usize), Unread> {
    let limits = *session.budget.limits();
    let mut inflate = match method {
        0 => None,
        8 => Some(DeflateDecoder::new(data)),
        _ => return Err(Unread::Member(format!("skipped a member: compression method {method} is not supported"))),
    };
    let mut stored = data;
    // Of a stored member the end is there to see. Of a compressed one it is
    // not: only a script may be the start of a JAR that runs by itself. (With
    // any other start the member is counted, as every one over the cap is.)
    let ends_as_zip = method == 0 && may_end_as_zip(data);
    let mut cap = if ends_as_zip { limits.max_artefact_bytes } else { limits.max_text_member_bytes };
    let mut out = Vec::new();
    let mut chunk = vec![0u8; CHUNK];
    loop {
        let read = match &mut inflate {
            Some(inflate) => inflate.read(&mut chunk),
            None => stored.read(&mut chunk),
        };
        let n = match read {
            Ok(0) => {
                let used = inflate.map_or(data.len() as u64, |d| d.total_in());
                let max = limits.max_text_member_bytes;
                if out.len() as u64 > max && super::sniff(&out).is_none() && !may_end_as_zip(&out) {
                    return Err(Unread::Member(super::LimitExceeded::Size { limit: max, size: out.len() as u64 }.to_string()));
                }
                return Ok((out, data.len() - usize::try_from(used).map_or(data.len(), |n| n.min(data.len()))));
            }
            Ok(n) => n,
            Err(e) => return Err(Unread::Member(format!("skipped a member: {}", read_error(&e)))),
        };
        session.budget.charge_bytes(n as u64).map_err(|e| Unread::Archive(e.to_string()))?;
        out.extend_from_slice(&chunk[..n]);
        let total = out.len() as u64;
        session.budget.check_ratio(data.len() as u64, total).map_err(|e| Unread::Member(e.to_string()))?;
        if total > cap && (super::sniff(&out).is_some() || out.starts_with(b"#!") || out.starts_with(JMOD)) {
            // A nested archive or an executable is read like one on disk.
            cap = limits.max_artefact_bytes;
        }
        if total > cap {
            return Err(Unread::Member(super::LimitExceeded::Size { limit: cap, size: total }.to_string()));
        }
    }
}

/// Whether a stored member that is no archive holds its own data descriptor:
/// a reader of streams ends the member there, and takes what follows for the
/// next entry.
fn ends_early(member: &[u8]) -> bool {
    let mut from = 0;
    while let Some(at) = member[from..].windows(4).position(|w| w == b"PK\x07\x08").map(|i| from + i) {
        if u32_at(member, at + 8) == Some(at as u64) || u64_at(member, at + 8) == Some(at as u64) {
            return !holds_zip(member);
        }
        from = at + 4;
    }
    false
}

/// What the caller has read of a file that holds a zip archive.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Claimed {
    /// The end of what a reader of another format has read or counted, from
    /// the start of the file.
    pub end: usize,
    /// It searched the whole file for PEM headers.
    pub searched: bool,
}

/// What [`walk_zip`] leaves to its caller.
pub(crate) struct Walked {
    /// The bytes before the archive that nothing has read.
    pub prefix: Range<usize>,
    /// PEM headers outside the members: in comments, extra fields and gaps.
    /// And the certificates of an APK's signature.
    pub findings: Vec<Finding>,
    /// Symbolic links, which are read as files that hold their target.
    pub links: usize,
}

/// Walk the zip archive in `bytes`, labelled `archive`, and hand each member
/// read in full to `visit`, until the artefact is at its cap on findings. Reaching a cap, a corrupt member or an encrypted
/// one is a warning. `Err` means the bytes are not a readable zip archive
/// (nothing was visited).
pub(crate) fn walk_zip(
    archive: &str,
    bytes: &[u8],
    claimed: Claimed,
    session: &mut Session,
    visit: &mut dyn FnMut(Member, &mut Session),
) -> Result<Walked, String> {
    let directories = directories(bytes);
    if directories.is_empty() {
        return Err("no central directory where an end record says".into());
    }
    let mut warnings = Warnings::default();
    let mut taken = Taken::default();
    for d in &directories {
        taken.structure(d.headers.clone());
        taken.structure(d.end..d.end + END_LEN);
        if let Some(at) = d.wide_end {
            taken.structure(at..at + 56);
            taken.structure(d.end - 20..d.end);
        }
    }
    let (mut all, mut left, mut links) = (true, 0, 0);
    'directories: for (i, directory) in directories.iter().enumerate() {
        let mut at = directory.headers.start;
        while let Some(central) = Header::central(&bytes[..directory.headers.end], at) {
            at = central.end;
            if let Err(e) = session.budget.charge_entry() {
                warnings.skip(session, archive, 1, e);
                all = false;
                break 'directories;
            }
            // Java gives the data of an entry under any name and mode. (A
            // directory's entry may hold an empty deflate stream, two bytes.)
            let name = central.name;
            let is_dir = name.last().is_some_and(|b| b"/\\".contains(b));
            let (name, nul) = before_nul(name);
            let name = &name[..name.iter().rposition(|b| !b"/\\".contains(b)).map_or(0, |i| i + 1)];
            let label = member_label(archive, name);
            if nul {
                warnings.skip(session, &label, 1, NUL_IN_NAME);
            }
            if !keeps_file_name(name) {
                warnings.skip(session, &label, 1, NAME_NOT_KEPT);
            }
            let local = directory.local(&central).and_then(|at| Some((at, Header::local(bytes, at)?)));
            let Some((start, local)) = local else {
                warnings.skip(session, &label, 1, "skipped a member: invalid zip structure");
                continue;
            };
            let data = usize::try_from(central.compressed).ok().and_then(|n| local.end.checked_add(n)).map(|end| local.end..end);
            let end = data.as_ref().map_or(bytes.len(), |data| data.end.min(bytes.len()));
            let entry = Entry { data: local.end, directory: i, header: central };
            if taken.overlaps(&(start..end)) {
                let of = |h: &Header| (h.method, h.compressed, h.size, h.crc);
                let listed = taken.0.get(&start).and_then(|part| part.entry.as_ref()).filter(|e| e.directory != i);
                match listed.filter(|e| of(&e.header) == of(&central)) {
                    // Another directory of the same file lists it as well.
                    Some(e) if e.header.same_name(&central) => {}
                    // The rules for this name have not read it.
                    Some(_) => {
                        let why = "read under the name that another directory of the archive gives it, not under this one";
                        warnings.skip(session, &label, 1, why);
                    }
                    None => warnings.skip(session, &label, 1, "skipped a member that shares its bytes with another"),
                }
                continue;
            }
            taken.0.insert(start, Part { end, entry: Some(entry) });
            links += usize::from(central.symbolic);
            if session.full {
                left += usize::from(!(is_dir && central.size == 0));
                continue;
            }
            if let Some(why) = disagreement(&central, &local) {
                warnings.skip(session, &label, 1, format!("read as the directory says, but {why}: other readers see another member"));
            }
            if is_dir && central.size == 0 && central.compressed <= 2 {
                continue;
            }
            if central.encrypted() {
                warnings.skip(session, &label, 1, "skipped an encrypted member: AegisQ never decrypts or tries passwords");
                continue;
            }
            let max = session.budget.limits().max_artefact_bytes;
            if central.size > max {
                warnings.skip(session, &label, 1, super::LimitExceeded::Size { limit: max, size: central.size });
                continue;
            }
            let Some(data) = data.and_then(|data| bytes.get(data)) else {
                warnings.skip(session, &label, 1, "skipped a member: the data ends early");
                continue;
            };
            match read_member(data, central.method, session) {
                Ok((member, unused)) => {
                    if unused > 0 {
                        warnings.skip(
                            session,
                            &label,
                            1,
                            format!("{unused} bytes behind the end of the compressed data were not analysed"),
                        );
                    }
                    if crc32(&member) != central.crc {
                        warnings.skip(
                            session,
                            &label,
                            1,
                            "the data does not have the checksum that the directory gives; read all the same",
                        );
                    }
                    if local.flags & 8 != 0 && central.method == 0 && ends_early(&member) {
                        warnings.skip(session, &label, 1, "a stored member that holds the end of its data: other readers see more members");
                    }
                    let warned = session.warnings.len();
                    visit(Member { label, bytes: member }, session);
                    warnings.absorb(session, warned);
                }
                Err(Unread::Member(why)) => warnings.skip(session, &label, 1, why),
                Err(Unread::Archive(why)) => {
                    warnings.skip(session, archive, 1, why);
                    all = false;
                    break 'directories;
                }
            }
        }
    }
    if left > 0 {
        warnings.skip(session, archive, left, format!("{left} {NOT_NEEDED}"));
    }
    let mut signature = Vec::new();
    let prefix = if all { count_the_rest(archive, bytes, claimed, &taken, &mut signature, &mut warnings, session) } else { 0..claimed.end };
    // The caller reads the prefix.
    let mut findings = match claimed.searched {
        true => Vec::new(),
        false => elf_pe::pem_in_parts(archive, bytes, prefix.end, &|range| taken.is_data(range), session),
    };
    findings.append(&mut signature);
    warnings.finish(session, archive);
    Ok(Walked { prefix: if all { prefix } else { 0..0 }, findings, links })
}

/// Count what of `bytes` is no part of the archive: local entries that no
/// directory lists (deleted ones, for one), which other readers find, and any
/// other data between, before and after the parts. Zeros are padding, and data
/// descriptors and an APK's signature, whose certificates go to `findings`,
/// belong where they are. Returns what comes before the archive, for the
/// caller to read.
fn count_the_rest(
    archive: &str,
    bytes: &[u8],
    claimed: Claimed,
    taken: &Taken,
    findings: &mut Vec<Finding>,
    warnings: &mut Warnings,
    session: &mut Session,
) -> Range<usize> {
    let some = |bytes: &[u8]| bytes.iter().any(|&b| b != 0);
    let first = taken.0.iter().find(|(_, part)| part.entry.is_some()).or(taken.0.iter().next()).map_or(0, |(&at, _)| at);
    let (mut at, mut before): (usize, Option<&Entry>) = (first, None);
    let (mut unlisted, mut gaps, mut gap_bytes, mut signature) = (0, 0, 0, None);
    for (&start, part) in taken.0.range(first..) {
        if start > at {
            let mut gap = &bytes[at..start];
            if let Some(e) = before {
                gap = after_descriptor(gap, e);
            }
            gap = after_fillers(gap);
            if let Some((rest, found)) = apk_signature(gap).filter(|_| part.entry.is_none()) {
                gap = rest;
                signature.get_or_insert_with(ApkSignature::default).add(found);
            }
            if some(gap) {
                let entries = local_headers(gap);
                unlisted += entries;
                gaps += usize::from(entries == 0);
                gap_bytes += if entries == 0 { gap.len() } else { 0 };
            }
        }
        if part.end >= at {
            (at, before) = (part.end, part.entry.as_ref());
        }
    }
    // The last part may be an end record with a comment.
    let comment = taken
        .0
        .range(..at)
        .next_back()
        .filter(|(&start, _)| starts_at(bytes, start, END))
        .and_then(|(&start, _)| u16_at(bytes, start + 20));
    let after = &bytes[(at + comment.unwrap_or(0)).min(bytes.len()).max(claimed.end.min(bytes.len()))..];
    let mut prefix = claimed.end.min(first)..first;
    // An archive in front of this one, or whatever else has a reader, is read
    // as itself; of the entries that this one no longer lists, it is not.
    if !holds_zip(&bytes[prefix.clone()]) {
        let entries = local_headers(&bytes[prefix.clone()]);
        if entries > 0 {
            unlisted += entries;
            let own = bytes[prefix.clone()].windows(4).position(|w| w == LOCAL).unwrap_or(0);
            prefix.end = prefix.start + own;
        }
    }
    if let Some(signature) = signature {
        let label = member_label(archive, b"(APK Signing Block)");
        let mut unread = signature.unread;
        for certificate in signature.certificates {
            let read = crate::material::read_der(&label, certificate, session.now);
            unread += read.unread;
            findings.extend(read.findings);
        }
        if unread > 0 {
            warnings.skip(session, &label, unread, format!("{unread} parts of an APK signature were not analysed"));
        }
    }
    if unlisted > 0 {
        warnings.skip(session, archive, unlisted, format!("{unlisted} entries that the central directory does not list were not read"));
    }
    if gaps > 0 {
        warnings.skip(
            session,
            archive,
            gaps,
            format!("{gap_bytes} bytes between the parts of the archive were searched for PEM headers only"),
        );
    }
    if some(after) {
        let what = if local_headers(after) > 0 { "bytes, with more entries," } else { "bytes" };
        warnings.skip(session, archive, 1, format!("{} {what} after the end of the archive were not analysed", after.len()));
    }
    prefix
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::binary::Limits;
    use std::io::{Cursor, Write};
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
        let r = walk_zip("a.jar", bytes, Claimed::default(), session, &mut |m, _| seen.push((m.label, m.bytes.len())));
        (r.map(|_| ()), seen)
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
        assert!(long.contains("a...a"));
        // The end says which rules apply, however long the archives' names.
        for archive in ["a.jar".to_string(), "b".repeat(5000)] {
            let label = member_label(&archive, format!("{}/{}\u{e9}/sshd_config", "a".repeat(300), "\u{e9}".repeat(300)).as_bytes());
            assert!(label.ends_with("\u{e9}/sshd_config") && label.contains("..."), "{label}");
            assert!(label.len() <= archive.len() + 4 + MAX_NAME_BYTES);
        }
        assert!(keeps_file_name(format!("{}/{}.py", "a".repeat(3000), "b".repeat(250)).as_bytes()));
        assert!(!keeps_file_name("b".repeat(256).as_bytes()) && !keeps_file_name(b"-----BEGIN X.py"));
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
        // Past the floor under which no ratio counts.
        let zeros = vec![0u8; 80 * 1024];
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
