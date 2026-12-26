//! JAR, WAR and EAR archives (workstream 07-01), walked in memory by
//! [`archive`](super::archive) within the scan's [`Limits`](super::Limits).
//!
//! Each member is read once and goes to one of:
//! - a class file (`0xCAFEBABE`): its constant pool is parsed with bounded
//!   counts and lengths, and only String constants (the literals of the
//!   class) and Class constants (the classes it refers to) are kept. A
//!   literal shaped like a JCA algorithm name (`"RSA/ECB/PKCS1Padding"`,
//!   `"SHA1withRSA"`, `"EC"`) goes through the algorithm taxonomy; a bare
//!   name counts only in a class that refers to a JCA engine class
//!   (`javax/crypto/Cipher`, `java/security/Signature`, ...). A literal
//!   holding a PEM block goes through the PEM rules (private keys: header
//!   only);
//! - a JKS, JCEKS or PKCS#12 key store, recognised by its magic bytes or DER
//!   prefix only, reported as possible private key material with the member
//!   path as evidence and no byte of it (THREAT_MODEL T32), as is one on disk.
//!   The lengths in it are followed to its end, and no further;
//! - anything else: the rules for files on disk (`crate::scan_bytes_in`), so
//!   properties, XML, Maven manifests, PEM and DER members are scanned like
//!   files, and nested archives are walked up to the depth cap.
//!
//! A class file on disk, outside an archive, is read the same way. What follows
//! the end of a class file or key store is read if it is a zip archive, and
//! counted if not; what stands in front of a zip archive is scanned as a file,
//! but for the four bytes that mark a JMOD file of the JDK.
//!
//! Nothing is decoded beyond the constant pool: no bytecode, no key store
//! contents, and nothing is decrypted or tried with a password.

use super::archive::{self, Claimed, Member};
use super::{elf_pe, Scanned, Session};
use crate::ScanStats;
use aegisq_core::algorithm::{self as alg, Algorithm, Primitive};
use aegisq_core::{AssetKind, Confidence, Finding, KeyMaterialKind, Location, Usage};
use std::collections::BTreeSet;
use std::fmt;
use std::sync::LazyLock;

/// Whether a zip larger than the text size cap is read (see
/// [`super::ArtefactKind::reads_large_files`]).
pub(crate) const READS_LARGE_FILES: bool = true;

/// The `by_kind` label a zip archive counts under.
const KIND: &str = "zip";

/// Scan a zip archive (a file on disk or a member of another archive).
/// `None`: the bytes are not a readable zip archive (a warning says why).
pub(crate) fn scan(rel_path: &str, bytes: &[u8], stats: &mut ScanStats, session: &mut Session) -> Option<Scanned> {
    scan_behind(rel_path, bytes, Claimed::default(), stats, session)
}

/// [`scan`] for a file of which another reader has read what `claimed` says:
/// an executable, a class file, a key store or a tar that is a zip archive as
/// well.
pub(crate) fn scan_behind(rel_path: &str, bytes: &[u8], claimed: Claimed, stats: &mut ScanStats, session: &mut Session) -> Option<Scanned> {
    let member_depth = session.depth + 1;
    if let Err(e) = session.budget.check_depth(member_depth) {
        session.not_analysed(rel_path, 1, e);
        return Some(Scanned { kind: KIND, findings: Vec::new() });
    }
    let mut findings = Vec::new();
    let unreported = session.unreported;
    let walked = archive::walk_zip(rel_path, bytes, claimed, session, &mut |member, session| {
        scan_member(member, member_depth, stats, session, &mut findings);
    });
    let scanned = match walked {
        Ok(walked) => {
            let mark = session.weighed;
            session.keep_weighed(&mut findings, walked.findings, mark);
            stats.skipped_links_and_special += walked.links;
            scan_prefix(rel_path, &bytes[walked.prefix], stats, session, &mut findings);
            Some(Scanned { kind: KIND, findings })
        }
        Err(why) => {
            session.not_analysed(rel_path, 1, format!("not a readable zip archive ({why}); skipped"));
            None
        }
    };
    session.warn_unreported(rel_path, unreported);
    scanned
}

/// Archives, or other files, one behind the other in front of a zip archive.
const MAX_PREFIXES: u32 = 4;

/// Scan what comes before the first entry of the zip archive `rel_path` by the
/// rules for a file of its own: a start script, the stub of a self-extracting
/// archive, another archive. What no rule reads is counted.
fn scan_prefix(rel_path: &str, bytes: &[u8], stats: &mut ScanStats, session: &mut Session, out: &mut Vec<Finding>) {
    if bytes.iter().all(|&b| b == 0) || bytes == archive::JMOD {
        return;
    }
    let len = bytes.len();
    let not_read = format_args!("{len} bytes before the first entry were not analysed");
    if session.prefixes >= MAX_PREFIXES {
        return session.not_analysed(rel_path, 1, not_read);
    }
    let (mark, counted, handled, ai_start) = (session.weighed, session.not_analysed, session.handled, session.ai_assets.len());
    let mut own = ScanStats::default();
    session.prefixes += 1;
    let mut found = crate::scan_bytes_in(rel_path, bytes, &mut own, session);
    session.prefixes -= 1;
    if session.honor_suppressions && session.handled == handled {
        let text = crate::file_text(rel_path, bytes);
        own.suppressed += crate::suppress::apply(&text, &mut found);
        crate::suppress::apply_ai(&text, &mut session.ai_assets[ai_start..]);
    }
    // One line that names an interpreter (a Python zip application) is all
    // there is to read.
    let line = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    let interpreter =
        line.starts_with(b"#!") && line.len() < 1024 && !line.iter().any(|b| b.is_ascii_control() && *b != b'\r' && *b != b'\t');
    let counts = own.skipped_unreadable + own.skipped_tfstate + own.unsupported_languages.len() + own.unread_archives.len();
    if own.files_scanned == 0 && counts == 0 && session.not_analysed == counted && !interpreter {
        session.not_analysed(rel_path, 1, not_read);
    }
    // Counted here, or a part of a file that is read.
    own.skipped_binary = 0;
    stats.suppressed += own.suppressed;
    stats.add_member_failures(&own);
    stats.skipped_links_and_special += own.skipped_links_and_special;
    session.keep_weighed(out, found, mark);
}

/// Scan one member read from an archive or an image layer (a class file, a
/// key store, or anything else through the rules for files on disk) with
/// `depth` archives around it. A fault in it costs this member only
/// ([`crate::guarded_member`]).
pub(crate) fn scan_member(member: Member, depth: u32, stats: &mut ScanStats, session: &mut Session, out: &mut Vec<Finding>) {
    let (label, kept) = (member.label.clone(), out.len());
    if crate::guarded_member(&label, stats, session, |stats, session| read_member(member, depth, stats, session, out)).is_none() {
        out.truncate(kept);
    }
}

fn read_member(member: Member, depth: u32, stats: &mut ScanStats, session: &mut Session, out: &mut Vec<Finding>) {
    let Member { label, bytes } = member;
    #[cfg(test)]
    crate::faults::at("member", &label);
    let mark = session.weighed;
    if let Some(claim) = claim(&label, &bytes, session) {
        let claimed = claim.claimed();
        if let Some(why) = claim.unread {
            session.not_analysed(&label, 1, why);
        }
        let mut found = claim.findings;
        let saved_depth = std::mem::replace(&mut session.depth, depth);
        super::scan_behind(&label, &bytes, claimed, stats, session, &mut found);
        session.depth = saved_depth;
        return session.keep_weighed(out, found, mark);
    }
    // Everything else gets the rules for files on disk, one level deeper.
    let mut member_stats = ScanStats::default();
    let handled = session.handled;
    let ai_start = session.ai_assets.len();
    let saved_depth = std::mem::replace(&mut session.depth, depth);
    let mut found = crate::scan_bytes_in(&label, &bytes, &mut member_stats, session);
    session.depth = saved_depth;
    let artefact = session.handled != handled;
    if member_stats.syntax_fallbacks > 0 && !artefact {
        session.warn(&label, "syntax analysis failed or exceeded its time budget; line rules only");
    }
    // `scan` applies `aegisq:ignore` to a file's own text only: a text
    // member's comments apply to its own findings, and to its own AI assets
    // (never a credential: `suppress::apply_ai`), here. A nested archive's
    // walker has already done so for each of its members.
    if session.honor_suppressions && !artefact && !found.is_empty() {
        stats.suppressed += crate::suppress::apply(&crate::file_text(&label, &bytes), &mut found);
    }
    if session.honor_suppressions && !artefact && session.ai_assets.len() > ai_start {
        crate::suppress::apply_ai(&crate::file_text(&label, &bytes), &mut session.ai_assets[ai_start..]);
    }
    stats.suppressed += member_stats.suppressed;
    if !artefact {
        // The other lists that grow with what members hold; a nested archive
        // has weighed those of its members.
        let at = session.weighed;
        session.weigh(&mut member_stats.runtime_selections, at);
        let mut assets = session.ai_assets.split_off(ai_start);
        let at = session.weighed;
        session.weigh(&mut assets, at);
        session.ai_assets.append(&mut assets);
    }
    // What the member (or, for a nested archive, its members) could not
    // analyse makes the scan incomplete as it would for a file on disk
    // (DA-6): before, these counts were dropped with `member_stats`.
    let stats_before = stats.runtime_selections.len();
    stats.add_member_failures(&member_stats);
    stats.skipped_links_and_special += member_stats.skipped_links_and_special;
    let max = session.budget.limits().max_findings_per_artefact;
    session.cap(&mut stats.runtime_selections, session.budget.limits().max_findings.max(stats_before));
    let mut assets = std::mem::take(&mut session.ai_assets);
    session.cap(&mut assets, max);
    session.ai_assets = assets;
    session.keep_weighed(out, found, mark);
}

/// What the first bytes of a file say that it is, when they are those of a
/// key store or a class file.
pub(crate) struct Claim {
    /// The `by_kind` label.
    pub kind: &'static str,
    pub findings: Vec<Finding>,
    /// Why its content was not read, if it was not.
    pub unread: Option<String>,
    /// Where it ends. What follows is no part of it: ten bytes make a class
    /// file of anything, and eight a key store.
    pub end: usize,
}

impl Claim {
    pub(crate) fn claimed(&self) -> Claimed {
        Claimed { end: self.end, searched: true }
    }
}

/// Read `bytes` as a key store or a class file, if they start as one does. PEM
/// headers are searched for in the whole file.
pub(crate) fn claim(label: &str, bytes: &[u8], session: &mut Session) -> Option<Claim> {
    if let Some(store) = KeyStore::sniff(bytes) {
        let mut findings = vec![store.finding(label)];
        findings.extend(elf_pe::pem_in_binary(label, bytes, session));
        return Some(Claim { kind: "key-store", findings, unread: None, end: store.end(bytes) });
    }
    let (findings, unread) = class_file(label, bytes, session)?;
    // Of a class that was not read, all is counted.
    let end =
        if unread.is_some() { bytes.len() } else { ConstantPool::parse(bytes).map_or(bytes.len(), |pool| class_end(bytes, pool.end)) };
    Some(Claim { kind: "class-file", findings, unread, end })
}

// ---------------------------------------------------------------- key stores

/// The finding for `bytes` when they are a key store: a member of an archive
/// or image layer, or a file on disk (`crate::scan_bytes_in`). Only the
/// leading bytes are looked at, and none reaches the finding (T32).
pub(crate) fn key_store(label: &str, bytes: &[u8]) -> Option<Finding> {
    KeyStore::sniff(bytes).map(|store| store.finding(label))
}

/// A key store recognised by its leading bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyStore {
    Jks,
    Jceks,
    Pkcs12,
}

/// DER `OBJECT IDENTIFIER` 1.2.840.113549.1.7 (PKCS #7 content types), the
/// `contentType` of a PFX's `authSafe`, without its last arc.
const PKCS7_OID_PREFIX: &[u8] = &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07];

impl KeyStore {
    /// JKS (`FEEDFEED`) and JCEKS (`CECECECE`) by magic and a version of 1
    /// or 2; PKCS#12 by its DER prefix: `SEQUENCE { INTEGER 3, SEQUENCE {
    /// OID pkcs7-data or pkcs7-signedData, ...` (RFC 7292). Only these
    /// leading bytes are looked at.
    fn sniff(b: &[u8]) -> Option<KeyStore> {
        let version = b.get(4..8).map(|v| u32::from_be_bytes([v[0], v[1], v[2], v[3]]));
        let known_version = matches!(version, Some(1 | 2));
        if b.starts_with(&[0xfe, 0xed, 0xfe, 0xed]) && known_version {
            return Some(KeyStore::Jks);
        }
        if b.starts_with(&[0xce, 0xce, 0xce, 0xce]) && known_version {
            return Some(KeyStore::Jceks);
        }
        let at = der_content(b, 0, 0x30)?;
        let at = der_content(b, at, 0x02)?;
        if b.get(at - 1) != Some(&1) || b.get(at) != Some(&3) {
            return None;
        }
        let at = der_content(b, at + 1, 0x30)?;
        let oid = b.get(at..at + PKCS7_OID_PREFIX.len() + 1)?;
        (oid.starts_with(PKCS7_OID_PREFIX) && matches!(oid[PKCS7_OID_PREFIX.len()], 1 | 2)).then_some(KeyStore::Pkcs12)
    }

    /// Where the key store in `b` ends. Of one that is damaged or cut short
    /// only the first bytes are known to be its own.
    fn end(self, b: &[u8]) -> usize {
        let end = match self {
            KeyStore::Pkcs12 => ber_end(b),
            KeyStore::Jks | KeyStore::Jceks => java_store_end(b),
        };
        end.filter(|&end| end <= b.len()).unwrap_or(4)
    }

    fn format(self) -> &'static str {
        match self {
            KeyStore::Jks => "JKS key store",
            KeyStore::Jceks => "JCEKS key store",
            KeyStore::Pkcs12 => "PKCS#12 key store",
        }
    }

    fn finding(self, label: &str) -> Finding {
        let how = match self {
            KeyStore::Pkcs12 => "DER prefix",
            KeyStore::Jks | KeyStore::Jceks => "magic bytes",
        };
        Finding::new(
            AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, format: self.format().into() },
            None,
            Usage::Unknown,
            Location { path: label.to_string(), line: None },
            "jar.keystore",
        )
        .with_evidence(&format!("{} ({how} at offset 0)", self.format()))
        .with_confidence(Confidence::Medium)
        .with_note("a key store may hold private keys; contents not read: AegisQ never decodes, decrypts or tries passwords on key stores")
    }
}

/// The end of the BER element at the start of `b`. Java and Bouncy Castle write
/// key stores with indefinite lengths, which two zero bytes end.
fn ber_end(b: &[u8]) -> Option<usize> {
    let (mut at, mut open) = (0usize, 0usize);
    loop {
        let (tag, len) = (*b.get(at)?, *b.get(at + 1)?);
        // PKCS#12 has no tags of more than one byte.
        if tag & 0x1f == 0x1f {
            return None;
        }
        at += 2;
        match len {
            0x80 => open += 1,
            0 if tag == 0 && open > 0 => open -= 1,
            _ => {
                let long = if len > 0x80 { b.get(at..at + usize::from(len & 0x7f))? } else { &[] };
                if long.len() > 4 {
                    return None;
                }
                let len = if len > 0x80 { long.iter().fold(0, |n, &x| (n << 8) | usize::from(x)) } else { usize::from(len) };
                at = at.checked_add(long.len())?.checked_add(len)?;
            }
        }
        if open == 0 {
            return Some(at);
        }
    }
}

/// The end of the sealed secret key at `at` in a JCEKS store: a Java object
/// stream (Java Object Serialization Specification, 6.4) with one object, of
/// `com.sun.crypto.provider.SealedObjectForKeyProtector`. Behind the
/// descriptions of its classes are two byte arrays (the parameters and the
/// encrypted key) and two strings (the algorithms).
fn sealed_key_end(b: &[u8], at: usize) -> Option<usize> {
    const CLASS: &[u8] = b"\xac\xed\0\x05sr\0\x33com.sun.crypto.provider.SealedObjectForKeyProtector";
    const CLASSES_MAX: usize = 512;
    let body = b.get(at..)?.strip_prefix(CLASS)?;
    let described = body[..body.len().min(CLASSES_MAX)].windows(2).position(|w| w == b"xp")? + 2;
    let mut rest = &body[described..];
    for array in [true, true, false, false] {
        let (&kind, after) = rest.split_first()?;
        let len = match (kind, array) {
            // Null, or the same string once more.
            (b'p', _) => 0,
            (b'q', false) => 4,
            (b'u', true) => {
                // The class, described (17 bytes behind the tag) or by number.
                let class = if after.first()? == &b'r' { 18 } else { 5 };
                let n = after.get(class..class + 4)?;
                (class + 4).checked_add(u32::from_be_bytes([n[0], n[1], n[2], n[3]]) as usize)?
            }
            (b't', false) => 2 + usize::from(u16::from_be_bytes([*after.first()?, *after.get(1)?])),
            _ => return None,
        };
        rest = after.get(len..)?;
    }
    Some(b.len() - rest.len())
}

/// The end of a JKS or JCEKS store (`sun.security.provider.JavaKeyStore`): the
/// entries, by their lengths alone, and a digest of 20 bytes.
fn java_store_end(b: &[u8]) -> Option<usize> {
    let u4 = |at: usize| b.get(at..at + 4).map(|v| u32::from_be_bytes([v[0], v[1], v[2], v[3]]) as usize);
    let text = |at: usize| b.get(at..at + 2).map(|v| at + 2 + usize::from(u16::from_be_bytes([v[0], v[1]])));
    let data = |at: usize| u4(at)?.checked_add(at + 4);
    let certificate = |at: usize| data(if u4(4)? == 2 { text(at)? } else { at });
    let mut at = 12;
    for _ in 0..u4(8)? {
        // The tag, the alias and a time.
        let entry = text(at + 4)? + 8;
        at = match u4(at)? {
            1 => {
                let mut at = data(entry)?;
                let chain = u4(at)?;
                at += 4;
                for _ in 0..chain {
                    at = certificate(at)?;
                }
                at
            }
            2 => certificate(entry)?,
            3 => sealed_key_end(b, entry)?,
            _ => return None,
        };
    }
    Some(at + 20)
}

/// The offset of the content of the DER element with `tag` at `at`, after
/// its length (short or long form up to 4 bytes, or BER indefinite).
fn der_content(b: &[u8], at: usize, tag: u8) -> Option<usize> {
    if *b.get(at)? != tag {
        return None;
    }
    let first = *b.get(at + 1)?;
    match first {
        0x00..=0x80 => Some(at + 2),
        0x81..=0x84 => {
            let n = usize::from(first & 0x7f);
            b.get(at + 2..at + 2 + n)?;
            Some(at + 2 + n)
        }
        _ => None,
    }
}

// --------------------------------------------------------------- class files

/// The findings of `bytes` when they are a class file, and why its constants
/// were not read, if they were not: a member of an archive or image layer, or
/// a file on disk (`crate::scan_bytes_in`). The caller counts what was not
/// read. PEM headers are searched for in the whole file: ten bytes make a
/// class file of any key, and OpenSSL skips what comes before the header.
pub(crate) fn class_file(label: &str, bytes: &[u8], session: &mut Session) -> Option<(Vec<Finding>, Option<String>)> {
    is_class_file(bytes).then(|| {
        let (mut found, unread) = match ConstantPool::parse(bytes) {
            Ok(pool) => (class_findings(label, &pool), None),
            Err(e) => (Vec::new(), Some(format!("not a readable class file: {e}"))),
        };
        found.extend(elf_pe::pem_in_binary(label, bytes, session).into_iter().map(|f| f.with_note("in a class file")));
        (found, unread)
    })
}

/// A class file: `CAFEBABE` and a major version from Java 1.0 (45) on. A
/// Mach-O universal binary shares the magic but has a small architecture
/// count where the version would be.
pub(crate) fn is_class_file(b: &[u8]) -> bool {
    b.len() >= 10 && b.starts_with(&[0xca, 0xfe, 0xba, 0xbe]) && (45..=255).contains(&u16::from_be_bytes([b[6], b[7]]))
}

/// Why a class file's constant pool could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ClassError {
    NotAClass,
    Truncated { index: u16 },
    UnknownTag { index: u16, tag: u8 },
    BadReference { index: u16 },
}

impl fmt::Display for ClassError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClassError::NotAClass => write!(f, "no class-file header"),
            ClassError::Truncated { index } => write!(f, "constant pool truncated at entry {index}"),
            ClassError::UnknownTag { index, tag } => write!(f, "unknown constant pool tag {tag} at entry {index}"),
            ClassError::BadReference { index } => write!(f, "constant pool entry {index} refers outside the pool"),
        }
    }
}

/// The String constants (literals) and Class constants (class names) of a
/// class file's constant pool. Everything else in the class is ignored.
#[derive(Debug, Default)]
pub(crate) struct ConstantPool<'a> {
    pub strings: Vec<&'a [u8]>,
    pub classes: Vec<&'a [u8]>,
    /// Where the pool ends.
    pub end: usize,
}

impl<'a> ConstantPool<'a> {
    /// Parse the constant pool (JVMS 4.4). The entry count is a u16, every
    /// length is checked against the bytes left, and only slices of `b` are
    /// kept, so memory is bounded by 65,535 entries whatever the input.
    pub(crate) fn parse(b: &'a [u8]) -> Result<ConstantPool<'a>, ClassError> {
        if !is_class_file(b) {
            return Err(ClassError::NotAClass);
        }
        let count = u16::from_be_bytes([b[8], b[9]]);
        let mut utf8: Vec<Option<&[u8]>> = vec![None; usize::from(count)];
        let (mut string_refs, mut class_refs) = (BTreeSet::new(), BTreeSet::new());
        let mut at = 10usize;
        let mut index: u16 = 1;
        while index < count {
            let truncated = ClassError::Truncated { index };
            let tag = *b.get(at).ok_or(truncated.clone())?;
            let u2 = |off: usize| b.get(at + off..at + off + 2).map(|s| u16::from_be_bytes([s[0], s[1]])).ok_or(truncated.clone());
            let (size, slots) = match tag {
                1 => {
                    let len = usize::from(u2(1)?);
                    utf8[usize::from(index)] = Some(b.get(at + 3..at + 3 + len).ok_or(truncated.clone())?);
                    (3 + len, 1)
                }
                7 => {
                    class_refs.insert(u2(1)?);
                    (3, 1)
                }
                8 => {
                    string_refs.insert(u2(1)?);
                    (3, 1)
                }
                3 | 4 => (5, 1),
                5 | 6 => (9, 2),
                9..=12 | 17 | 18 => (5, 1),
                15 => (4, 1),
                16 | 19 | 20 => (3, 1),
                tag => return Err(ClassError::UnknownTag { index, tag }),
            };
            b.get(at..at + size).ok_or(truncated)?;
            at += size;
            index = index.saturating_add(slots);
        }
        // Each entry once: 65,000 references to one long literal are cheap to
        // write, and comparing that many copies of it is not.
        let resolve = |refs: BTreeSet<u16>| -> Result<Vec<&'a [u8]>, ClassError> {
            refs.into_iter().map(|r| utf8.get(usize::from(r)).copied().flatten().ok_or(ClassError::BadReference { index: r })).collect()
        };
        Ok(ConstantPool { strings: resolve(string_refs)?, classes: resolve(class_refs)?, end: at })
    }
}

/// The end of the class file `b`, whose constant pool ends at `pool` (JVMS
/// 4.1), or `pool` when what follows is not the rest of a class.
fn class_end(b: &[u8], pool: usize) -> usize {
    let u2 = |at: usize| b.get(at..at.checked_add(2)?).map(|v| usize::from(u16::from_be_bytes([v[0], v[1]])));
    let attributes = |mut at: usize| {
        let count = u2(at)?;
        at += 2;
        for _ in 0..count {
            let len = b.get(at + 2..at + 6)?;
            at = at.checked_add(6)?.checked_add(u32::from_be_bytes([len[0], len[1], len[2], len[3]]) as usize)?;
        }
        Some(at)
    };
    let end = || {
        // Access flags, this class, the superclass and the interfaces.
        let mut at = pool + 8 + 2 * u2(pool + 6)?;
        // Fields, then methods.
        for _ in 0..2 {
            let count = u2(at)?;
            at += 2;
            for _ in 0..count {
                at = attributes(at + 6)?;
            }
        }
        attributes(at)
    };
    end().filter(|&end| end <= b.len()).unwrap_or(pool)
}

/// A JCA engine class: a class that refers to one takes algorithm names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Engine {
    Cipher,
    Signature,
    KeyAgreement,
    Kem,
    KeyPairGenerator,
    KeyGenerator,
    KeyFactory,
    SecretKeyFactory,
    MessageDigest,
    Mac,
    Parameters,
}

fn engine(class: &[u8]) -> Option<Engine> {
    Some(match class {
        b"javax/crypto/Cipher" => Engine::Cipher,
        b"java/security/Signature" => Engine::Signature,
        b"javax/crypto/KeyAgreement" => Engine::KeyAgreement,
        b"javax/crypto/KEM" => Engine::Kem,
        b"java/security/KeyPairGenerator" => Engine::KeyPairGenerator,
        b"javax/crypto/KeyGenerator" => Engine::KeyGenerator,
        b"java/security/KeyFactory" => Engine::KeyFactory,
        b"javax/crypto/SecretKeyFactory" => Engine::SecretKeyFactory,
        b"java/security/MessageDigest" => Engine::MessageDigest,
        b"javax/crypto/Mac" => Engine::Mac,
        b"javax/crypto/spec/SecretKeySpec"
        | b"java/security/spec/ECGenParameterSpec"
        | b"java/security/AlgorithmParameters"
        | b"java/security/AlgorithmParameterGenerator" => Engine::Parameters,
        _ => return None,
    })
}

/// The shape of a literal that names a JCA algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    /// `algorithm/mode/padding`, a Cipher transformation.
    Transformation,
    /// `<digest>with<signature>`, a Signature algorithm.
    Signature,
    /// A standard name (`RSA`, `EC`, `SHA-256`, `HmacSHA256`, a curve):
    /// counted only in a class that refers to an engine class.
    Name,
}

static SIGNATURE_NAME: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(
        r"(?i)^(?:md2|md5|sha-?1|sha-?(?:224|256|384|512)|sha3-(?:224|256|384|512)|ripemd160|none)with(?:rsa|rsa/pss|rsaandmgf1|ecdsa|ecdsainp1363format|dsa|dsainp1363format|plain-ecdsa)$",
    )
    .unwrap()
});

static STANDARD_NAME: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(
        r"(?i)^(?:rsa|rsassa-pss|ec|ecdsa|ecdh|dsa|dh|diffiehellman|x25519|x448|ed25519|ed448|eddsa|ml-kem(?:-512|-768|-1024)?|ml-dsa(?:-44|-65|-87)?|aes(?:-128|-192|-256|_128|_192|_256)?|des|desede|tripledes|rc4|arcfour|blowfish|chacha20(?:-poly1305)?|md2|md5|sha-?1|sha-?(?:224|256|384|512)|sha3-(?:224|256|384|512)|hmac(?:md5|sha-?1|sha-?(?:224|256|384|512)|sha3-(?:224|256|384|512))|pbkdf2withhmacsha-?(?:1|224|256|384|512)|secp(?:224|256|384|521)r1|secp256k1|prime256v1)$",
    )
    .unwrap()
});

/// No JCA name or transformation is longer.
const MAX_NAME: usize = 64;

/// The shape of `s` when it names a JCA algorithm. Short, no spaces, and one
/// of the shapes above; prose and identifiers do not qualify.
fn shape(s: &str) -> Option<Shape> {
    if !(2..=MAX_NAME).contains(&s.len()) || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-/_".contains(&b)) {
        return None;
    }
    let parts: Vec<&str> = s.split('/').collect();
    if parts.len() == 3 && parts.iter().all(|p| !p.is_empty()) && parts[2].to_ascii_lowercase().ends_with("padding") {
        return Some(Shape::Transformation);
    }
    if SIGNATURE_NAME.is_match(s) {
        return Some(Shape::Signature);
    }
    STANDARD_NAME.is_match(s).then_some(Shape::Name)
}

fn usage_of(a: &Algorithm, shape: Shape) -> Usage {
    match (shape, a.primitive) {
        (_, Primitive::Hash | Primitive::Mac | Primitive::Xof) => Usage::Integrity,
        (Shape::Transformation, _) => Usage::DataEncryption,
        (Shape::Signature, _) => Usage::Authentication,
        (_, Primitive::KeyAgree | Primitive::Kem) => Usage::KeyEstablishment,
        (_, Primitive::Signature) => Usage::Authentication,
        (_, Primitive::Ae | Primitive::BlockCipher | Primitive::StreamCipher) => Usage::DataEncryption,
        _ => Usage::Unknown,
    }
}

fn algorithms(s: &str) -> Vec<Algorithm> {
    let lower = s.to_ascii_lowercase();
    if lower == "ec" || lower.starts_with("secp") || lower == "prime256v1" {
        return vec![alg::ec_public_key(s)];
    }
    alg::identify_all(s)
}

/// Findings for one class file's literals.
pub(crate) fn class_findings(label: &str, pool: &ConstantPool) -> Vec<Finding> {
    let engines: BTreeSet<Engine> = pool.classes.iter().filter_map(|c| engine(c)).collect();
    let literals: BTreeSet<&[u8]> = pool.strings.iter().copied().filter(|s| s.len() <= MAX_NAME).collect();
    let mut out = Vec::new();
    for raw in literals {
        let text = String::from_utf8_lossy(raw);
        let Some(shape) = shape(&text) else { continue };
        let confidence = match shape {
            Shape::Name if engines.is_empty() => continue,
            Shape::Name => Confidence::Medium,
            Shape::Transformation if engines.contains(&Engine::Cipher) => Confidence::High,
            Shape::Signature if engines.contains(&Engine::Signature) => Confidence::High,
            Shape::Transformation | Shape::Signature => Confidence::Medium,
        };
        for a in algorithms(&text) {
            let usage = usage_of(&a, shape);
            out.push(
                Finding::new(AssetKind::Algorithm, Some(a), usage, Location { path: label.to_string(), line: None }, "jar.class-constant")
                    .with_evidence(&format!("string constant \"{text}\""))
                    .with_confidence(confidence)
                    .with_note("class-file string constant; the call that uses it is not resolved"),
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::archive::tests::{session, zip_of};
    use crate::binary::Limits;

    /// A class file with the given constant pool entries (already encoded).
    fn class_with(entries: &[Vec<u8>], count: u16) -> Vec<u8> {
        let mut b = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52];
        b.extend_from_slice(&count.to_be_bytes());
        for e in entries {
            b.extend_from_slice(e);
        }
        b.extend_from_slice(&[0; 8]);
        b
    }

    fn utf8(s: &str) -> Vec<u8> {
        let mut e = vec![1];
        e.extend_from_slice(&(s.len() as u16).to_be_bytes());
        e.extend_from_slice(s.as_bytes());
        e
    }

    fn reference(tag: u8, index: u16) -> Vec<u8> {
        let mut e = vec![tag];
        e.extend_from_slice(&index.to_be_bytes());
        e
    }

    /// A class referring to `engines` with the string literals `literals`.
    fn class(engines: &[&str], literals: &[&str]) -> Vec<u8> {
        let mut entries = Vec::new();
        let mut index = 1u16;
        for name in engines.iter().chain(literals) {
            entries.push(utf8(name));
            let tag = if engines.contains(name) { 7 } else { 8 };
            entries.push(reference(tag, index));
            index += 2;
        }
        // A Long takes two slots.
        entries.push(vec![5, 0, 0, 0, 0, 0, 0, 0, 1]);
        index += 2;
        class_with(&entries, index)
    }

    fn names(fs: &[Finding]) -> Vec<(String, &'static str, Confidence)> {
        fs.iter().map(|f| (f.name(), f.usage.label(), f.confidence)).collect()
    }

    fn scan_class(bytes: &[u8]) -> Vec<Finding> {
        let (found, unread) = class_file("a.jar!A.class", bytes, &mut session(Limits::default())).unwrap();
        assert_eq!(unread, None);
        found
    }

    #[test]
    fn jca_literals_in_a_class_are_findings() {
        let b = class(
            &["javax/crypto/Cipher", "java/security/Signature", "java/security/KeyPairGenerator"],
            &["RSA/ECB/PKCS1Padding", "SHA1withRSA", "EC", "AES/GCM/NoPadding", "ML-KEM-768"],
        );
        let f = scan_class(&b);
        let got = names(&f);
        use Confidence::*;
        for want in [
            ("RSA".to_string(), "data-encryption", High),
            ("RSA".to_string(), "authentication", High),
            ("SHA-1".to_string(), "integrity", High),
            ("EC".to_string(), "authentication", Medium),
            ("AES-GCM".to_string(), "data-encryption", High),
            ("ML-KEM-768".to_string(), "key-establishment", Medium),
        ] {
            assert!(got.contains(&want), "{want:?} not in {got:?}");
        }
        assert_eq!(f.len(), 6, "{got:?}");
        let rsa = f.iter().find(|f| f.evidence.contains("PKCS1Padding")).unwrap();
        assert_eq!(rsa.location, Location { path: "a.jar!A.class".into(), line: None });
        assert_eq!(rsa.detector, "jar.class-constant");
        assert_eq!(rsa.evidence, "string constant \"RSA/ECB/PKCS1Padding\"");
    }

    #[test]
    fn prose_identifiers_and_bare_names_without_an_engine_are_not_findings() {
        // Prose, an identifier-like literal, a near miss and an OID.
        let b = class(&["javax/crypto/Cipher"], &["RSA keys are rotated every year", "EC2", "rsaKeySize", "description", "1.2.840.113549"]);
        assert!(scan_class(&b).is_empty());
        // A bare name in a class with no JCA engine class.
        let b = class(&["java/lang/String"], &["RSA", "EC", "MD5"]);
        assert!(scan_class(&b).is_empty());
        // Class names and other UTF8 constants are never literals.
        let b = class(&["javax/crypto/Cipher", "RSA"], &[]);
        assert!(scan_class(&b).is_empty());
        // Distinctive shapes count without an engine class, at medium confidence.
        let b = class(&[], &["DESede/CBC/PKCS5Padding", "SHA256withECDSA"]);
        let got = names(&scan_class(&b));
        assert!(got.iter().all(|g| g.2 == Confidence::Medium), "{got:?}");
        assert_eq!(got.len(), 2, "{got:?}");
    }

    #[test]
    fn a_pem_private_key_literal_is_reported_by_its_header_only() {
        let body = "QUVHSVNRLUZBS0UtS0VZLUlOLUNMQVNTLU5PVC1BLUtFWQ==";
        let pem = format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n");
        let f = scan_class(&class(&[], &[&pem]));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].detector, "pem.private-key");
        assert!(f[0].evidence.starts_with("at offset 0x") && f[0].evidence.ends_with(": -----BEGIN PRIVATE KEY-----"), "{}", f[0].evidence);
        assert_eq!(f[0].location.line, None);
        let json = serde_json::to_string(&f).unwrap();
        assert!(!json.contains(body) && !json.contains("QUVHSVNR"), "{json}");
    }

    #[test]
    fn malformed_class_files_fail_cleanly() {
        let good = class(&["javax/crypto/Cipher"], &["RSA"]);
        for cut in 0..good.len() - 8 {
            let _ = ConstantPool::parse(&good[..cut]);
        }
        assert_eq!(ConstantPool::parse(&good[..12]).unwrap_err(), ClassError::Truncated { index: 1 });
        assert_eq!(ConstantPool::parse(b"\xca\xfe\xba\xbe\0\0\0\x02\0\x05").unwrap_err(), ClassError::NotAClass, "Mach-O fat header");
        assert!(matches!(ConstantPool::parse(&class_with(&[vec![99]], 2)), Err(ClassError::UnknownTag { index: 1, tag: 99 })));
        assert!(matches!(ConstantPool::parse(&class_with(&[reference(8, 9)], 2)), Err(ClassError::BadReference { index: 9 })));
        assert!(matches!(ConstantPool::parse(&class_with(&[reference(8, 1)], 2)), Err(ClassError::BadReference { index: 1 })));
        // A Utf8 length past the end, and the maximum count with no entries.
        assert!(ConstantPool::parse(&class_with(&[vec![1, 0xff, 0xff, b'a']], 2)).is_err());
        assert!(ConstantPool::parse(&class_with(&[], u16::MAX)).is_err());
        // A Long in the last slot does not overflow the index.
        assert!(ConstantPool::parse(&class_with(&[vec![5, 0, 0, 0, 0, 0, 0, 0, 0]], 2)).is_ok());
    }

    #[test]
    fn a_key_store_ends_where_its_structure_says() {
        let long = |n: u32| n.to_be_bytes().to_vec();
        let text = |s: &[u8]| [&(s.len() as u16).to_be_bytes()[..], s].concat();
        let certificate = [text(b"X.509"), long(4), b"FAKE".to_vec()].concat();
        let entry = |tag: u32| [long(tag), text(b"alias"), vec![0; 8]].concat();
        let key = [entry(1), long(3), b"KEY".to_vec(), long(2), certificate.clone(), certificate.clone()].concat();
        let trusted = [entry(2), certificate].concat();
        for magic in [0xfeed_feed, 0xcece_cece] {
            let store = [long(magic), long(2), long(2), key.clone(), trusted.clone(), vec![7; 20]].concat();
            let kind = KeyStore::sniff(&store).unwrap();
            let end = store.len();
            assert_eq!(kind.end(&store), end);
            assert_eq!(kind.end(&[&store[..], b"more"].concat()), end);
            // Cut short, or no entry: only the magic is the store's.
            assert_eq!(kind.end(&store[..end - 1]), 4);
            assert_eq!(kind.end(&[long(magic), long(2), long(1), b"password=1".to_vec()].concat()), 4);
        }
        // Secret keys, as `keytool -genseckey` writes them.
        let class = b"\xac\xed\0\x05sr\0\x33com.sun.crypto.provider.SealedObjectForKeyProtector12345678\x02\0\0xr\0\x01S12345678\x02\0\0xp";
        let bytes = b"ur\0\x02[B12345678\x02\0\0xp";
        let first = [entry(3), class.to_vec(), bytes.to_vec(), long(3), b"xpx".to_vec()].concat();
        let sealed = [&first[..], b"uq\0~\0\x05", &long(4), b"FAKE", b"t\0\x03PBEt\0\x03PBE"].concat();
        let shared = [&first[..], b"pt\0\x03PBEq\0~\0\x07"].concat();
        let store = [long(0xcece_cece), long(2), long(3), sealed, shared, trusted, vec![7; 20]].concat();
        assert_eq!(KeyStore::Jceks.end(&store), store.len());
        assert_eq!(KeyStore::Jceks.end(&[&store[..], b"more"].concat()), store.len());
        // Another object: what it holds is not known.
        let other = [long(0xcece_cece), long(2), long(1), entry(3), b"\xac\xed\0\x05sr\0\x01Xmore".to_vec()].concat();
        assert_eq!(KeyStore::Jceks.end(&other), 4);
        // PKCS#12, with definite and indefinite lengths.
        let der = b"\x30\x07\x02\x01\x03\x30\x02\x05\0more";
        assert_eq!(KeyStore::Pkcs12.end(der), 9);
        let ber = b"\x30\x80\x02\x01\x03\x30\x80\x24\x80\x04\x01x\0\0\0\0\0\0more";
        assert_eq!(KeyStore::Pkcs12.end(ber), ber.len() - 4);
        assert_eq!(KeyStore::Pkcs12.end(b"\x30\x82\x01\0\x02\x01\x03"), 4);
    }

    #[test]
    fn key_stores_are_recognised_by_magic_or_der_prefix_only() {
        let mut p12 = vec![0x30, 0x82, 0x01, 0x00, 0x02, 0x01, 0x03, 0x30, 0x80];
        p12.extend_from_slice(PKCS7_OID_PREFIX);
        p12.push(1);
        p12.extend_from_slice(b"AEGISQ-FAKE-BODY");
        assert_eq!(KeyStore::sniff(&p12), Some(KeyStore::Pkcs12));
        assert_eq!(KeyStore::sniff(b"\xfe\xed\xfe\xed\0\0\0\x02\0\0\0\x01"), Some(KeyStore::Jks));
        assert_eq!(KeyStore::sniff(b"\xce\xce\xce\xce\0\0\0\x02rest"), Some(KeyStore::Jceks));
        // Negative cases: a certificate (SEQUENCE, SEQUENCE), PKCS#12 with
        // another version, a JKS magic with an unknown version, text, and
        // truncations of each.
        let mut cert = vec![0x30, 0x82, 0x01, 0x00, 0x30, 0x82, 0x00, 0xf0, 0xa0, 0x03, 0x02, 0x01, 0x02];
        cert.extend_from_slice(&[0; 16]);
        let mut v2 = p12.clone();
        v2[6] = 2;
        for not in [&cert[..], &v2, b"\xfe\xed\xfe\xed\0\0\0\x07", b"-----BEGIN PRIVATE KEY-----", b""] {
            assert_eq!(KeyStore::sniff(not), None, "{not:?}");
        }
        for cut in 0..p12.len() - 16 {
            assert_eq!(KeyStore::sniff(&p12[..cut]), None, "cut at {cut}");
        }
        let f = KeyStore::Pkcs12.finding("a.jar!client.p12");
        assert_eq!(f.name(), "private key (PKCS#12 key store)");
        assert_eq!(f.evidence, "PKCS#12 key store (DER prefix at offset 0)");
        assert!(!f.evidence.contains("FAKE"));
    }

    #[test]
    fn members_of_a_jar_go_to_the_class_keystore_and_text_rules() {
        let cls = class(&["javax/crypto/Cipher"], &["DESede/CBC/PKCS5Padding"]);
        // No entries, and a digest.
        let jks = b"\xfe\xed\xfe\xed\0\0\0\x02\0\0\0\0AEGISQ-FAKE-DIGEST--".to_vec();
        let pem = b"# aegisq:ignore not suppressible\n-----BEGIN RSA PRIVATE KEY-----\nQUVHSVNR\n-----END RSA PRIVATE KEY-----\n";
        let py = b"import hashlib\nh = hashlib.md5(b'x')  # aegisq:ignore cache key\n";
        let bytes = zip_of(&[("a/B.class", &cls, true), ("conf/k.jks", &jks, true), ("conf/k.pem", pem, true), ("tool.py", py, true)]);
        let mut stats = ScanStats::default();
        let mut s = session(Limits::default());
        s.honor_suppressions = true;
        let found = scan("app.jar", &bytes, &mut stats, &mut s).unwrap();
        assert_eq!(found.kind, "zip");
        let got: Vec<(&str, String, Option<&str>)> =
            found.findings.iter().map(|f| (f.location.path.as_str(), f.name(), f.suppressed.as_deref())).collect();
        assert_eq!(
            got,
            [
                ("app.jar!a/B.class", "3DES".to_string(), None),
                ("app.jar!conf/k.jks", "private key (JKS key store)".to_string(), None),
                ("app.jar!conf/k.pem", "private key (PKCS#1 RSA)".to_string(), None),
                ("app.jar!tool.py", "MD5".to_string(), Some("cache key")),
            ]
        );
        assert_eq!(found.findings[2].location.line, Some(2));
        assert_eq!(stats.suppressed, 1, "the private key is never suppressed");
        assert!(s.warnings.is_empty(), "{:?}", s.warnings);
        assert_eq!(stats.files_scanned, 0, "members are not counted as files");
    }

    /// `levels` zips nested in each other, the innermost holding a class.
    fn nested(levels: usize) -> Vec<u8> {
        let mut bytes = class(&["javax/crypto/Cipher"], &["RC4"]);
        let mut name = "Deep.class".to_string();
        for i in 0..levels {
            bytes = zip_of(&[(name.as_str(), &bytes, true)]);
            name = format!("l{i}.jar");
        }
        bytes
    }

    #[test]
    fn nesting_stops_at_the_depth_cap() {
        let mut stats = ScanStats::default();
        // A JAR on disk (depth 0) holding 3 levels: the class is at depth 3.
        let mut s = session(Limits::default());
        let found = scan("a.jar", &nested(3), &mut stats, &mut s).unwrap();
        assert_eq!(found.findings.len(), 1, "{:?}", s.warnings);
        assert_eq!(found.findings[0].location.path, "a.jar!l1.jar!l0.jar!Deep.class");
        assert!(s.warnings.is_empty());
        // 10 levels: stops at depth 3 with one warning.
        let mut s = session(Limits::default());
        let found = scan("a.jar", &nested(10), &mut stats, &mut s).unwrap();
        assert!(found.findings.is_empty());
        assert_eq!(s.warnings, ["a.jar!l8.jar!l7.jar!l6.jar: skipped a member: archives nested more than 3 deep"]);
        assert_eq!(s.depth, 0, "depth restored");
    }

    #[test]
    fn a_42_zip_style_bomb_stops_at_its_limits() {
        // 16 highly compressible members, then 16 archives per level, 5
        // levels deep (as 42.zip): 16^5 MiB if every member were inflated.
        let mut bytes = vec![0u8; 1024 * 1024];
        for level in 0..5 {
            let names: Vec<String> = (0..16).map(|i| format!("{level}-{i}.{}", if level == 0 { "bin" } else { "zip" })).collect();
            let members: Vec<(&str, &[u8], bool)> = names.iter().map(|n| (n.as_str(), bytes.as_slice(), true)).collect();
            bytes = zip_of(&members);
        }
        assert!(bytes.len() < 1024 * 1024, "{}", bytes.len());
        let mut stats = ScanStats::default();
        let mut s = session(Limits::default());
        s.budget.start_artefact();
        let found = scan("42.zip", &bytes, &mut stats, &mut s).unwrap();
        assert!(found.findings.is_empty());
        assert!(s.warnings.iter().all(|w| w.contains("skipped") || w.contains("stopped") || w.contains("not shown")), "{:?}", s.warnings);
        assert!(s.warnings.iter().any(|w| w.contains("nested more than 3 deep")), "{:?}", s.warnings);
        assert!(s.budget.decompressed() < 64 * 1024 * 1024, "{}", s.budget.decompressed());

        // Two levels: the members are reached, and each is abandoned as it
        // passes the ratio.
        let mut bytes = vec![0u8; 1024 * 1024];
        for level in 0..2 {
            let names: Vec<String> = (0..16).map(|i| format!("{level}-{i}")).collect();
            let members: Vec<(&str, &[u8], bool)> = names.iter().map(|n| (n.as_str(), bytes.as_slice(), true)).collect();
            bytes = zip_of(&members);
        }
        let mut s = session(Limits::default());
        let found = scan("bomb.zip", &bytes, &mut stats, &mut s).unwrap();
        assert!(found.findings.is_empty());
        assert!(s.warnings.iter().any(|w| w.contains("inflates past 100:1")), "{:?}", s.warnings);
        assert!(s.budget.decompressed() < 64 * 1024 * 1024, "{}", s.budget.decompressed());
    }

    #[test]
    fn an_unreadable_zip_is_not_handled() {
        let mut stats = ScanStats::default();
        let mut s = session(Limits::default());
        assert!(scan("bad.jar", b"PK\x03\x04 not really", &mut stats, &mut s).is_none());
        assert_eq!(s.warnings.len(), 1);
        assert!(s.warnings[0].starts_with("bad.jar: not a readable zip archive ("), "{:?}", s.warnings);
    }
}
