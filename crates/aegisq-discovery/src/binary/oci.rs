//! Container images and tar archives, read from local paths only (workstream
//! 07-03, THREAT_MODEL T31 and T32).
//!
//! What is read:
//! - an OCI image layout: a directory (`aegisq scan --image DIR`) or a
//!   tarball of one (`oci-layout`, `index.json`, `blobs/<alg>/<hex>`), as
//!   `skopeo copy ... oci-archive:` and `docker save` (25 and later) write it;
//! - a `docker save` tarball in the legacy layout (`manifest.json` and
//!   `<id>/layer.tar`);
//! - any other tar, or gzip-compressed tar, found in a scan: its members are
//!   scanned like a JAR's.
//!
//! There are no registry pulls and no network access: `aegisq scan` stays
//! offline, and `--image` refuses an argument that looks like a registry
//! reference or a URL ([`check_local`]).
//!
//! An image's `index.json`, manifests and `manifest.json` are read with a
//! 1 MiB cap each into typed structures that keep only digests and layer
//! paths; at most 64 manifests (nested indexes 4 deep) and 1,024 layer
//! references are followed. A digest is only used as a blob name when it is
//! `algorithm:encoded` with a lowercase alphanumeric algorithm and an
//! encoded part of letters, digits, `=`, `_` and `-` (so never `/` or `..`).
//! Each layer blob is hashed and checked against its SHA-256 or SHA-512
//! digest (AQ-09, [`check_digest`]); a layer that does not match is still
//! scanned, labelled `unverified:<digest>`, with a warning. Each manifest
//! and nested index blob is checked the same way; one that does not match
//! is still followed, with a warning, and every layer it names is labelled
//! `unverified:`. Either counts as not analysed: the bytes that the digest
//! names were not seen. The top `index.json` has no digest to check against, and
//! a legacy `docker save` names its layers by path, so neither is checked.
//!
//! Each layer (gzip through `flate2`'s pure-Rust backend, or plain tar) is
//! walked as a stream, never extracted: the scan's [`Budget`] is charged for
//! every byte the stream yields (so a gzip bomb stops at the scan's
//! decompressed-byte cap) and a gzip stream may not inflate past the 100:1
//! ratio of its compressed size, nor all levels of an artefact together past
//! that of the artefact ([`Budget::start_artefact_of`]). A gzip stream may have
//! several members, each of which is charged even when it is empty, and what
//! follows an end-of-archive marker is read or counted. Files that no
//! manifest names are scanned too. Every header's checksum is verified, GNU
//! long names are read up to 4 KiB and PAX headers, global ones too, up to
//! 64 KiB. GNU tar, Python and Go do not give a member the same name for every
//! mix of these headers: where they differ, that is counted (`Names::resolve`),
//! as is a NUL byte in a PAX name, where some of them end the name and others
//! do not. A long name of GNU tar ends there for all. A PAX `size` record or an
//! old GNU sparse member stops the walk with a warning (AegisQ would otherwise
//! read the member's data at a different offset than other tar readers). The
//! blocks of the headers, PAX records and what fills a block up are searched for
//! PEM headers only. A byte of a name that is not UTF-8 is kept apart from others
//! ([`key`]). Member names are labels only
//! (`image.tar!sha256:<layer>!etc/ssh/ssh_host_ed25519_key`), with control
//! characters replaced and their length capped; they are never joined to a
//! file-system path. Symbolic and hard links are recorded in the layer model
//! (a link replaces what was at its path). A symbolic link is not followed, but
//! for the layers of a legacy `docker save`, which names a layer that two
//! images share by a link; like a special file it is in the coverage of the
//! scan as `link-or-special`.
//! A hard link is a second name of a file in the archive: where that name
//! leads to other rules than the file's own (`names.rs`), the file is read
//! under it too, in a second pass over the stream and within the same budgets.
//! A hard link to a file that is nowhere in the archive, or in no layer, is
//! counted: extracting it would name a file that was there before. So is one
//! whose file hangs on a symbolic link. A layer
//! that is a JSON document, such as an attestation, is scanned as a file.
//!
//! Each regular member is read up to the text-member cap (2 MiB), or the
//! artefact cap (64 MiB) when its first bytes are an artefact's (a nested
//! JAR, an executable, a tar) or its last may be a zip's, and goes through `jar::scan_member`: class
//! files, key stores by magic, and the rules for files on disk (so PEM keys,
//! including `/etc/ssh/ssh_host_*_key`, are reported by header only, and
//! nested JARs and ELF/PE files go through their modules). An image counts as
//! one archive around its files: a file in a layer is at depth 1, a class
//! file in a JAR in a layer at depth 2.
//!
//! Whiteouts are applied logically: a finding from a layer whose file a
//! later layer deletes (`.wh.<name>`, or `.wh..wh..opq` for a directory) or
//! replaces is kept, with a note that the file is not in the final file
//! system but still ships in its layer. There is no such note when a hard link
//! keeps the file under another name, when a symbolic link may, or when a layer
//! was not read whole. AI
//! assets ([`scan_image_with_ai`], `aegisq scan --ai --image`) come from the
//! same members through the same path, but get no such note yet.

use super::archive::{self, clean, read_error, Claimed, Member, Warnings};
use super::limits::RATIO_FLOOR;
use super::names::{self, Again, Kind, Links, OtherName, Unresolved};
use super::{jar, sniff, ArtefactKind, Budget, LimitExceeded, Limits, Scanned, Session, SNIFF_BYTES};
use crate::{ScanOptions, ScanResult, ScanStats};
use aegisq_core::Finding;
use flate2::bufread::GzDecoder;
use serde::Deserialize;
use std::borrow::Cow;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::io::{self, Read};
use std::ops::{Bound, Range};
use std::path::{Path, PathBuf};
use std::rc::Rc;

/// Whether a tar or gzip file larger than the text size cap is read (see
/// [`super::ArtefactKind::reads_large_files`]).
pub(crate) const READS_LARGE_FILES: bool = true;

/// The `by_kind` labels: a plain tar, a gzip-compressed tar, an image.
const KIND_TAR: &str = "tar";
const KIND_GZIP: &str = "gzip";
const KIND_IMAGE: &str = "image";

/// Cap on `index.json`, `manifest.json` and each manifest or index blob.
pub const MAX_JSON_BYTES: u64 = 1024 * 1024;
/// Manifests (and nested indexes) followed per image.
pub const MAX_MANIFESTS: usize = 64;
/// Layer references read across an image's manifests.
pub const MAX_LAYERS: usize = 1024;
/// Indexes nested in an image index.
const MAX_INDEX_DEPTH: u32 = 4;
/// Cap on a GNU long name or long link header's data.
const MAX_LONG_NAME: u64 = 4096;
/// Cap on a PAX extended header's data.
const MAX_PAX_HEADER: u64 = 64 * 1024;
/// What the names in global PAX headers may take in one tar, counted for every
/// member that they apply to: a header of 64 KiB before 100,000 members of 512
/// bytes would be gigabytes of names.
const MAX_GLOBAL_NAMES: u64 = 16 * 1024 * 1024;
/// No blob or layer path is this long: a longer one is refused.
const MAX_LAYER_PATH: usize = 256;
/// Gzip members read from one stream. A layer may hold one per file
/// (eStargz), and each costs a new decoder however little it holds.
const MAX_GZIP_MEMBERS: usize = 200_000;
/// What opening one more gzip member is charged, in decompressed bytes: an
/// empty one yields none, and 40 KB of them, compressed once more, kept a scan
/// busy for seconds.
const GZIP_MEMBER_COST: u64 = 512;
/// Bytes of member names kept to tell which files later layers hide, and as
/// many to tell what hard links are to.
pub(super) const MAX_EFFECT_BYTES: usize = 32 * 1024 * 1024;
/// A zstd frame (`application/vnd.oci.image.layer.v1.tar+zstd`).
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

// ------------------------------------------------------------- the CLI path

/// Why `aegisq scan --image` could not scan an image. Each is a usage error
/// (exit 2) in the CLI.
#[derive(Debug, thiserror::Error)]
pub enum ImageError {
    #[error(
        "{0:?} looks like a registry reference or a URL: aegisq scan reads local images only and never contacts a registry; \
         export the image first (docker save IMAGE -o image.tar, or skopeo copy docker://IMAGE oci-archive:image.tar) and scan that file"
    )]
    Remote(String),
    #[error("image path {0} does not exist (aegisq scan reads local images only)")]
    NotFound(String),
    #[error("{path} is not an OCI image layout or a docker save tarball: {why}")]
    NotAnImage { path: String, why: String },
    #[error("cannot read {path}: {why}")]
    Read { path: String, why: String },
}

/// The local path named by `scan --image ARG`. An argument with `://`
/// (`https://`, `docker://`, `oci://`) is always refused, and one that does
/// not exist is refused as a registry reference when it has a `:` or `@`
/// (`alpine:3.20`, `ghcr.io/org/app@sha256:...`), so a typo never becomes a
/// pull: there is no network code behind `--image`.
pub fn check_local(arg: &str) -> Result<PathBuf, ImageError> {
    if arg.contains("://") {
        return Err(ImageError::Remote(arg.to_string()));
    }
    let path = PathBuf::from(arg);
    if std::fs::symlink_metadata(&path).is_err() {
        if arg.contains(':') || arg.contains('@') {
            return Err(ImageError::Remote(arg.to_string()));
        }
        return Err(ImageError::NotFound(arg.to_string()));
    }
    Ok(path)
}

/// Scan one container image at a local path: an OCI image layout directory,
/// or a tarball (plain or gzip-compressed) of an OCI layout or of a `docker
/// save`. Findings are labelled `<image>!<layer digest>!<path in layer>`.
pub fn scan_image(path: &Path, opts: &ScanOptions) -> Result<ScanResult, ImageError> {
    scan_image_inner(path, opts, false).map(|(result, _)| result)
}

/// [`scan_image`], with the AI rules ([`crate::ai`], `aegisq scan --ai
/// --image`) on every layer member as well: the crypto result is the same
/// as [`scan_image`]'s, and the AI assets come separately, in canonical
/// order with their fingerprints, as from [`crate::scan_with_ai`]. An
/// `aegisq:ignore` in a member's text suppresses that member's AI assets as
/// on disk (never a credential).
pub fn scan_image_with_ai(path: &Path, opts: &ScanOptions) -> Result<(ScanResult, Vec<aegisq_core::AiAsset>), ImageError> {
    let (result, mut assets) = scan_image_inner(path, opts, true)?;
    crate::ai::callsite::apply_gateway_hosts(&mut assets, &opts.ai_gateway_hosts);
    aegisq_core::ai::assign_fingerprints(&mut assets);
    Ok((result, assets))
}

fn scan_image_inner(path: &Path, opts: &ScanOptions, ai: bool) -> Result<(ScanResult, Vec<aegisq_core::AiAsset>), ImageError> {
    let shown = path.display().to_string();
    let meta = std::fs::metadata(path).map_err(|_| ImageError::NotFound(shown.clone()))?;
    let name = std::fs::canonicalize(path)
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| shown.clone());
    let name = archive::member_label("", name.as_bytes()).trim_start_matches('!').to_string();
    let not_image = |why: String| ImageError::NotAnImage { path: shown.clone(), why };

    let mut session = Session::for_scan(opts);
    session.honor_suppressions = opts.honor_suppressions;
    session.include_tfstate = opts.include_tfstate;
    session.ai = ai;
    // The files of a layout directory add to its size as they are read.
    session.budget.start_artefact_of(0);
    session.recognised += 1;
    let limits = opts.limits;
    let mut stats = ScanStats { files_seen: 1, ..ScanStats::default() };

    let findings = if meta.is_dir() {
        let dir = cap_std::fs::Dir::open_ambient_dir(path, cap_std::ambient_authority())
            .map_err(|e| not_image(format!("cannot open the layout directory ({})", clean(e))))?;
        let src = Source::Dir(dir);
        src.read("oci-layout", MAX_JSON_BYTES).map_err(|why| not_image(format!("no oci-layout file ({why})")))?;
        scan_as_image(&name, &src, 1, &mut stats, &mut session).map_err(not_image)?
    } else {
        // Named by the user, so a link is followed; a FIFO or a device is
        // refused, never waited for.
        let read_err = |e: io::Error| ImageError::Read { path: shown.clone(), why: clean(e) };
        let (file, meta) = crate::fsread::open_regular(path, true).map_err(read_err)?;
        let max = limits.max_artefact_bytes;
        let over = |size: u64| ImageError::Read { path: shown.clone(), why: LimitExceeded::Size { limit: max, size }.to_string() };
        if meta.len() > max {
            return Err(over(meta.len()));
        }
        let mut bytes = Vec::new();
        if !crate::fsread::read_rest(&file, max, &mut bytes).map_err(read_err)? {
            return Err(over(bytes.len() as u64));
        }
        session.budget.start_artefact_of(bytes.len() as u64);
        let tar: Cow<[u8]> = match sniff(&bytes) {
            Some(ArtefactKind::Gzip) => Cow::Owned(inflate(&name, &bytes, &mut session).map_err(not_image)?),
            _ => Cow::Borrowed(&bytes),
        };
        let index = index_tar(&tar, &limits).map_err(|why| not_image(format!("not a readable tar archive ({why})")))?;
        if detect(&index.members).is_none() {
            return Err(not_image("it holds neither oci-layout and index.json nor manifest.json".into()));
        }
        index.report(&name, &mut session);
        let src = Source::Tar { bytes: &tar, index: Box::new(index) };
        let mut findings = scan_as_image(&name, &src, 1, &mut stats, &mut session).map_err(not_image)?;
        if let Source::Tar { index, .. } = &src {
            let index = matches!(tar, Cow::Borrowed(_)).then_some(&**index);
            scan_beside(&name, &bytes, index, &mut stats, &mut session, &mut findings);
        }
        findings
    };
    session.handled += 1;
    stats.files_scanned = 1;
    stats.by_kind.insert(KIND_IMAGE.into(), 1);
    stats.artefact_parts_not_analysed += session.not_analysed;
    let assets = std::mem::take(&mut session.ai_assets);
    Ok((ScanResult { root: path.to_path_buf(), findings, stats, warnings: session.warnings }, assets))
}

/// Inflate a gzip-compressed image tarball into memory, within the scan's
/// budget, the ratio cap and the artefact cap. What follows the last block
/// that inflates is counted as not analysed.
fn inflate(name: &str, bytes: &[u8], session: &mut Session) -> Result<Vec<u8>, String> {
    let limits = *session.budget.limits();
    let compressed = Some(bytes.len() as u64);
    let meter = Meter::new(compressed, &session.budget);
    let mut out = Vec::new();
    let read = Metered { inner: Gunzip::new(bytes, &meter), meter: &meter }.take(limits.max_artefact_bytes + 1).read_to_end(&mut out);
    let synced = meter.sync(&mut 0, &mut session.budget);
    if let Err(e) = read {
        if let Some(why) = meter.reason() {
            return Err(why);
        }
        if out.len() < 512 {
            return Err(format!("not a readable gzip stream ({})", read_error(&e)));
        }
        session.not_analysed(name, 1, format!("stopped: {}", read_error(&e)));
    }
    if meter.pem.get() {
        session.not_analysed(name, 1, PEM_IN_HEADERS);
    }
    synced.map_err(|e| e.to_string())?;
    if out.len() as u64 > limits.max_artefact_bytes {
        return Err(format!("it decompresses past the {}-byte artefact cap", limits.max_artefact_bytes));
    }
    Ok(out)
}

/// Inflates every member of a gzip stream held in memory, as `gzip -d` does:
/// streams written one after the other are one stream (RFC 1952, section
/// 2.2). Zero bytes after the last member are padding; anything else there is
/// an error, so that the reader counts it.
struct Gunzip<'a> {
    member: Option<GzDecoder<&'a [u8]>>,
    members: usize,
    meter: &'a Meter,
}

impl<'a> Gunzip<'a> {
    fn new(bytes: &'a [u8], meter: &'a Meter) -> Self {
        Gunzip { member: Some(GzDecoder::new(bytes)), members: 1, meter }
    }
}

/// Whether `bytes`, which no reader gives as a file, have a PEM header.
fn has_pem(bytes: &[u8]) -> bool {
    bytes.windows(11).any(|w| w == b"-----BEGIN ")
}

/// The warning for one in the headers of an archive.
const PEM_IN_HEADERS: &str = "a PEM header in the headers of the archive or between its members was not analysed";

impl Read for Gunzip<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while let Some(member) = &mut self.member {
            let n = member.read(buf)?;
            if n > 0 {
                return Ok(n);
            }
            if let Some(header) = member.header() {
                let parts = [header.filename(), header.comment(), header.extra()];
                self.meter.pem.set(self.meter.pem.get() || parts.into_iter().flatten().any(has_pem));
            }
            let rest = self.member.take().map_or(&[][..], GzDecoder::into_inner);
            if rest.iter().all(|&b| b == 0) {
                break;
            }
            if !rest.starts_with(&[0x1f, 0x8b]) {
                return Err(archive::fixed("the gzip stream is followed by other data"));
            }
            self.members += 1;
            if self.members > MAX_GZIP_MEMBERS {
                return Err(archive::fixed("the gzip stream has too many members"));
            }
            self.meter.charge(GZIP_MEMBER_COST)?;
            self.member = Some(GzDecoder::new(rest));
        }
        Ok(0)
    }
}

// ---------------------------------------------------------- the scan hook

/// Scan a tar or gzip file, or member (`kind` says which). `None`: not
/// handled (not a readable tar, or a gzip stream that does not hold a tar).
pub(crate) fn scan(kind: ArtefactKind, rel_path: &str, bytes: &[u8], stats: &mut ScanStats, session: &mut Session) -> Option<Scanned> {
    let depth = session.depth + 1;
    if kind == ArtefactKind::Gzip {
        match gzip_holds_tar(bytes, session) {
            Ok(true) => {}
            Ok(false) => return None,
            Err(why) => {
                session.not_analysed(rel_path, 1, format!("not a readable gzip stream ({why}); skipped"));
                return None;
            }
        }
        let mut findings = walk_members(rel_path, Stream::Gzip(bytes), depth, stats, session)?;
        scan_beside(rel_path, bytes, None, stats, session, &mut findings);
        return Some(Scanned { kind: KIND_GZIP, findings });
    }
    let index = match index_tar(bytes, session.budget.limits()) {
        Ok(index) => index,
        Err(why) => {
            session.not_analysed(rel_path, 1, format!("not a readable tar archive ({why}); skipped"));
            return None;
        }
    };
    let src = Source::Tar { bytes, index: Box::new(index) };
    let format = if let Source::Tar { index, .. } = &src { detect(&index.members) } else { None };
    if let Some(format) = format {
        match scan_as_image(rel_path, &src, depth, stats, session) {
            Ok(mut findings) => {
                if let Source::Tar { index, .. } = &src {
                    index.report(rel_path, session);
                    scan_beside(rel_path, bytes, Some(index), stats, session, &mut findings);
                }
                return Some(Scanned { kind: KIND_IMAGE, findings });
            }
            Err(why) if format == Format::Oci => {
                session.warn(rel_path, format!("not a readable OCI image layout ({why}); scanned as a tar archive"));
            }
            // A `manifest.json` that is not a docker save manifest: a tar.
            Err(_) => {}
        }
    }
    let mut findings = walk_members(rel_path, Stream::Tar(bytes), depth, stats, session)?;
    if let Source::Tar { index, .. } = &src {
        scan_beside(rel_path, bytes, Some(index), stats, session, &mut findings);
    }
    Some(Scanned { kind: KIND_TAR, findings })
}

/// Read the zip archive that `bytes`, a tar with the members `index` or a gzip
/// stream, are as well: what comes before one is no matter to its readers, and
/// a tar or gzip header has room for it. One inside a member is read there.
fn scan_beside(
    rel_path: &str,
    bytes: &[u8],
    index: Option<&TarIndex>,
    stats: &mut ScanStats,
    session: &mut Session,
    out: &mut Vec<Finding>,
) {
    let members: Vec<Range<usize>> = index.map(|i| i.files.iter().map(|(_, r)| r.clone()).collect()).unwrap_or_default();
    if archive::holds_zip_outside(bytes, &members) {
        let claimed = Claimed { end: bytes.len(), searched: false };
        if let Some(found) = jar::scan_behind(rel_path, bytes, claimed, stats, session) {
            session.keep(out, found.findings);
        }
    }
}

/// Whether a gzip stream's first 512 decompressed bytes are a tar header.
/// `Err`: the stream cannot be read.
fn gzip_holds_tar(bytes: &[u8], session: &mut Session) -> Result<bool, String> {
    let meter = Meter::new(Some(bytes.len() as u64), &session.budget);
    let mut block = Vec::with_capacity(512);
    let read = Metered { inner: Gunzip::new(bytes, &meter), meter: &meter }.take(512).read_to_end(&mut block);
    // The walk reads the block again, and charges it.
    let synced = meter.sync(&mut (block.len() as u64), &mut session.budget);
    read.map_err(|e| meter.reason().unwrap_or_else(|| read_error(&e).to_string()))?;
    synced.map_err(|e| e.to_string())?;
    Ok(block.len() == 512 && is_tar_block(&block))
}

/// Whether `bytes` are a tar behind blocks of zeros, which `tar -i` skips. A
/// sparse disk image starts with zeros too, so there must be a header.
pub(crate) fn starts_with_zeros(bytes: &[u8]) -> bool {
    bytes.first() == Some(&0)
        && bytes.iter().position(|&b| b != 0).is_some_and(|at| at >= 512 && bytes.get(at / 512 * 512..).is_some_and(is_tar_header))
}

/// A tar header block, or a block of zeros (an empty archive).
fn is_tar_block(b: &[u8]) -> bool {
    b.get(..512).is_some_and(|b| b.iter().all(|&x| x == 0)) || is_tar_header(b)
}

/// A tar header: 512 bytes that hold their own checksum, as the sum of
/// unsigned bytes or, as some old writers have it, of signed ones. This is
/// all that tells a tar of before POSIX (v7), which has no `ustar` magic. GNU
/// tar skips a NUL byte before the digits, and Python takes a checksum in base
/// 256 (a first byte of 0x80, then a big-endian number).
pub(crate) fn is_tar_header(b: &[u8]) -> bool {
    let Some(b) = b.get(..512) else { return false };
    let field = &b[148..156];
    let stored = if field[0] == 0x80 {
        field[1..].iter().fold(0i64, |n, &c| n * 256 + i64::from(c))
    } else {
        let mut digits = field.iter().skip_while(|&&c| c == b' ' || c == 0).take_while(|c| (b'0'..=b'7').contains(c)).peekable();
        if digits.peek().is_none() {
            return false;
        }
        digits.fold(0i64, |n, &c| n * 8 + i64::from(c - b'0'))
    };
    let sum = |of: fn(u8) -> i64| -> i64 { b.iter().enumerate().map(|(i, &x)| if (148..156).contains(&i) { 32 } else { of(x) }).sum() };
    // A block of zeros with a checksum of its own is not a header.
    b[..148].iter().any(|&x| x != 0) && (stored == sum(i64::from) || stored == sum(|x| i64::from(x.cast_signed())))
}

/// Walk a tar that is not an image, and scan each regular member with
/// `depth` archives around it.
fn walk_members(archive: &str, stream: Stream<'_>, depth: u32, stats: &mut ScanStats, session: &mut Session) -> Option<Vec<Finding>> {
    if let Err(e) = session.budget.check_depth(depth) {
        session.not_analysed(archive, 1, e);
        return Some(Vec::new());
    }
    let mut findings = Vec::new();
    let unreported = session.unreported;
    let mut walked = walk_tar(archive, stream, false, 0, session, &mut |entry, session| {
        stats.skipped_links_and_special += usize::from(entry.skipped);
        if let Some(bytes) = entry.bytes {
            jar::scan_member(Member { label: entry.label, bytes }, depth, stats, session, &mut findings);
        }
    });
    if let Ok(TarWalk { links, .. }) = &mut walked {
        for (n, why) in unread_links(&names::resolve(&mut [("".into(), &mut *links)])) {
            session.not_analysed(archive, n, why);
        }
        if !links.again.is_empty() {
            let own = by_member(&findings);
            read_again(archive, stream, false, &links.again, session, &mut |other, target, bytes, session| {
                let label = label_of(archive, &other.path);
                let start = findings.len();
                jar::scan_member(Member { label, bytes }, depth, stats, session, &mut findings);
                keep_new(&mut findings, start, own.get(&label_of(archive, target)), target);
            });
        }
    }
    session.warn_unreported(archive, unreported);
    match walked {
        Ok(_) => Some(findings),
        Err(why) => {
            session.not_analysed(archive, 1, format!("not a readable tar archive ({why}); skipped"));
            None
        }
    }
}

// ------------------------------------------------------------- the metering

/// A tar to walk, as it is or compressed with gzip.
#[derive(Clone, Copy)]
enum Stream<'a> {
    Tar(&'a [u8]),
    Gzip(&'a [u8]),
}

impl<'a> Stream<'a> {
    /// A layer's blob, which is one or the other.
    fn of(blob: &'a [u8]) -> Stream<'a> {
        if blob.starts_with(&[0x1f, 0x8b]) {
            Stream::Gzip(blob)
        } else {
            Stream::Tar(blob)
        }
    }

    fn compressed(self) -> Option<u64> {
        match self {
            Stream::Tar(_) => None,
            Stream::Gzip(bytes) => Some(bytes.len() as u64),
        }
    }

    fn reader(self, meter: &'a Meter) -> Box<dyn Read + 'a> {
        match self {
            Stream::Tar(bytes) => Box::new(bytes),
            Stream::Gzip(bytes) => Box::new(Gunzip::new(bytes, meter)),
        }
    }
}

/// Why a metered stream stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Trip {
    Budget,
    Ratio,
}

/// Counts the bytes a stream yields and refuses those past what the scan's
/// budget, or the stream's ratio cap, allows. Shared (through `Cell`s) by the
/// reader inside [`TarReader`] and the walk that charges the budget.
struct Meter {
    read: Cell<u64>,
    /// Stream bytes allowed: those read when the budget was last charged,
    /// plus what is left in it.
    allow: Cell<u64>,
    /// The cap of the budget that `allow` is from.
    budget: Cell<LimitExceeded>,
    /// Stream bytes allowed by the ratio (a gzip stream), or `u64::MAX`.
    ratio_cap: u64,
    max_ratio: u64,
    compressed: u64,
    tripped: Cell<Option<Trip>>,
    /// The header of a gzip member has a name, a comment or an extra field
    /// with a PEM header in it.
    pem: Cell<bool>,
}

impl Meter {
    /// A meter for a stream of `compressed` bytes (gzip), or `None` (a tar).
    fn new(compressed: Option<u64>, budget: &Budget) -> Meter {
        let max_ratio = budget.limits().max_ratio;
        let ratio_cap = compressed.map_or(u64::MAX, |c| c.saturating_mul(max_ratio).max(RATIO_FLOOR));
        let (left, cap) = budget.remaining();
        let (read, allow, tripped) = (Cell::new(0), Cell::new(left), Cell::new(None));
        Meter {
            read,
            allow,
            budget: Cell::new(cap),
            ratio_cap,
            max_ratio,
            compressed: compressed.unwrap_or_default(),
            tripped,
            pem: Cell::new(false),
        }
    }

    /// Charge the budget for the bytes read since `charged`, then allow the
    /// stream what the budget has left (nested scans charge it too).
    fn sync(&self, charged: &mut u64, budget: &mut Budget) -> Result<(), LimitExceeded> {
        let read = self.read.get();
        budget.charge_bytes(read.saturating_sub(*charged))?;
        *charged = read;
        let (left, cap) = budget.remaining();
        self.allow.set(read.saturating_add(left));
        self.budget.set(cap);
        Ok(())
    }

    fn limit(&self) -> u64 {
        self.allow.get().min(self.ratio_cap)
    }

    /// Stop the stream at the cap that it reached.
    fn stop(&self) -> io::Error {
        self.tripped.set(Some(if self.ratio_cap <= self.allow.get() { Trip::Ratio } else { Trip::Budget }));
        io::Error::other("a scan limit was reached")
    }

    /// Count `cost` bytes for work that yields none.
    fn charge(&self, cost: u64) -> io::Result<()> {
        let read = self.read.get().saturating_add(cost);
        if read > self.limit() {
            return Err(self.stop());
        }
        self.read.set(read);
        Ok(())
    }

    /// The warning, when this meter stopped the stream.
    fn reason(&self) -> Option<String> {
        Some(match self.tripped.get()? {
            Trip::Budget => self.budget.get().to_string(),
            Trip::Ratio => {
                format!("stopped: the gzip stream inflates past {}:1 of its {} compressed bytes", self.max_ratio, self.compressed)
            }
        })
    }
}

struct Metered<'m, R> {
    inner: R,
    meter: &'m Meter,
}

impl<R: Read> Read for Metered<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let m = self.meter;
        let (read, limit) = (m.read.get(), m.limit());
        if read >= limit {
            // At the limit, the end of the stream is fine and more data is not.
            let mut probe = [0u8; 1];
            if self.inner.read(&mut probe)? == 0 {
                return Ok(0);
            }
            return Err(m.stop());
        }
        let max = usize::try_from(limit - read).map_or(buf.len(), |left| left.min(buf.len()));
        let n = self.inner.read(&mut buf[..max])?;
        // `inner` may have charged for its own work.
        m.read.set(m.read.get() + n as u64);
        Ok(n)
    }
}

// ------------------------------------------------------------ the tar walker

/// One entry of a tar, as handed to a walk's visitor.
pub(crate) struct TarEntry {
    /// The entry's name without leading `/` and `./`, empty or `.` segments
    /// (`..` is kept): a key for whiteouts, never a file-system path.
    pub path: String,
    /// `archive!path`, for findings and warnings.
    pub label: String,
    /// A regular member's bytes, when read in full within the caps.
    pub bytes: Option<Vec<u8>>,
    /// What a hard link is another name of, as `path`; more than one where
    /// readers differ.
    pub links: Vec<String>,
    /// A symbolic link, a hard link to one, or a device or FIFO: out of the
    /// scan's scope, as on disk.
    pub skipped: bool,
    /// Most readers do not get as far as this entry.
    pub after_end: bool,
}

/// A character for each byte from 0x80 on, of those that Unicode gives to
/// nobody: for a name that is not UTF-8. See [`key`].
const BYTES: u32 = 0x10_ff00;

/// `raw` as text that differs for names that differ: with U+FFFD for every
/// byte that is not UTF-8, two files of a Latin-1 archive were one, and a hard
/// link to the first gave the second. [`shown`] is what people see of it.
fn key(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len());
    let byte = |b: &u8| char::from_u32(BYTES + u32::from(*b)).unwrap_or('\u{fffd}');
    for chunk in raw.utf8_chunks() {
        for c in chunk.valid().chars() {
            // One of these characters itself is taken apart, or it would be
            // the key of another name.
            match is_byte(c) {
                true => out.extend(c.encode_utf8(&mut [0; 4]).as_bytes().iter().map(byte)),
                false => out.push(c),
            }
        }
        out.extend(chunk.invalid().iter().map(byte));
    }
    out
}

fn is_byte(c: char) -> bool {
    u32::from(c) >= BYTES
}

/// A [`key`] as it is shown, and as the rules see it.
fn shown(key: &str) -> Cow<'_, str> {
    match key.contains(is_byte) {
        true => Cow::Owned(key.chars().map(|c| if is_byte(c) { '\u{fffd}' } else { c }).collect()),
        false => Cow::Borrowed(key),
    }
}

/// The label of the member with the key `path`.
fn label_of(archive: &str, path: &str) -> String {
    archive::member_label(archive, shown(path).as_bytes())
}

/// The entry's name as a key: see [`TarEntry::path`].
fn normalize(raw: &[u8]) -> String {
    key(raw).split('/').filter(|p| !p.is_empty() && *p != ".").collect::<Vec<_>>().join("/")
}

/// The records of a PAX extended header that matter here.
#[derive(Debug, Default, PartialEq, Eq)]
struct Pax {
    path: Option<Vec<u8>>,
    link: Option<Vec<u8>>,
    size: bool,
    /// A `GNU.sparse.*` record: the member's data is a map and the pieces of
    /// a file with holes, not the file.
    sparse: bool,
    /// `GNU.sparse.name`: the member's name (its header has a made-up one).
    sparse_name: Option<Vec<u8>>,
    /// One of these names holds a NUL byte and is cut there, as GNU tar does.
    /// Python keeps all of it, and Go refuses the archive.
    nul: bool,
}

/// Parse PAX records (`<len> <key>=<value>\n`, POSIX pax). `None`: malformed.
fn parse_pax(mut data: &[u8]) -> Option<Pax> {
    let mut pax = Pax::default();
    while !data.is_empty() {
        if data.iter().all(|&b| b == 0) {
            break;
        }
        let space = data.iter().take(20).position(|&b| b == b' ')?;
        let len: usize = std::str::from_utf8(&data[..space]).ok()?.parse().ok()?;
        if len <= space + 1 || len > data.len() {
            return None;
        }
        let record = data[space + 1..len].strip_suffix(b"\n")?;
        let eq = record.iter().position(|&b| b == b'=')?;
        let mut value = || {
            let (name, nul) = archive::before_nul(&record[eq + 1..]);
            pax.nul |= nul;
            name.to_vec()
        };
        match &record[..eq] {
            b"path" => pax.path = Some(value()),
            b"linkpath" => pax.link = Some(value()),
            b"size" => pax.size = true,
            key if key.starts_with(b"GNU.sparse.") => {
                pax.sparse = true;
                if key == b"GNU.sparse.name" {
                    pax.sparse_name = Some(value());
                }
            }
            _ => {}
        }
        data = &data[len..];
    }
    Some(pax)
}

/// The names that global PAX headers give to every member after them.
#[derive(Debug, Default)]
struct GlobalNames {
    /// GNU tar: those of the last global header alone.
    last: Option<Vec<u8>>,
    /// Python: the last one that any gave, an empty one too.
    any: Option<Vec<u8>>,
    /// The last target of a link.
    link: Option<Vec<u8>>,
    /// One of them was cut at a NUL byte ([`Pax::nul`]).
    nul: bool,
}

impl GlobalNames {
    /// The bytes that are copied for a member.
    fn len(&self) -> u64 {
        [&self.last, &self.any, &self.link].into_iter().flatten().map(|n| n.len() as u64).sum()
    }
}

/// The names that extended headers before a member give it.
#[derive(Debug, Default)]
struct Names {
    /// Python takes the first long name or `path` record.
    first: Option<Vec<u8>>,
    /// The last GNU long name, and what the last PAX header says.
    long: Option<Vec<u8>>,
    pax: Option<Vec<u8>>,
    /// As `long` and `pax`, without what comes before a global header: to Go
    /// that is an entry, which ends what the headers before it say.
    go_long: Option<Vec<u8>>,
    go_pax: Option<Vec<u8>>,
}

impl Names {
    /// The member's name, and whether GNU tar, Python and Go (`layer`, as
    /// container runtimes read one) give it the same. GNU tar prefers a PAX
    /// header to a global one and that to a long name, and an empty record
    /// says nothing to it; Go prefers a long name and does not apply global
    /// headers. Measured with GNU tar 1.35, Python 3.13 and Go's `archive/tar`
    /// (the test `names_are_those_that_the_readers_give`).
    fn resolve(self, global: &GlobalNames, header: Vec<u8>, layer: bool) -> (Vec<u8>, bool) {
        let some = |n: &Option<Vec<u8>>| n.clone().filter(|n| !n.is_empty());
        let gnu = some(&self.pax).or_else(|| some(&global.last)).or_else(|| some(&self.long)).unwrap_or_else(|| header.clone());
        let go = some(&self.go_long).or_else(|| some(&self.go_pax)).unwrap_or_else(|| header.clone());
        let python = self.first.or_else(|| global.any.clone()).unwrap_or(header);
        let same = gnu == go && gnu == python;
        (if layer { go } else { gnu }, same)
    }
}

/// What [`TarReader::next_entry`] found.
enum Next {
    Entry(Head),
    End,
    /// The first header is not a tar header: nothing was read.
    NotTar(String),
    /// Stop the walk; the text is the warning.
    Stop(String),
}

/// An entry's header, with the long name or PAX path that came before it.
struct Head {
    raw: Vec<u8>,
    kind: Kind,
    /// Bytes of data to read through the [`TarReader`].
    size: u64,
    /// Something about this entry that was not analysed as a tar program
    /// would read it: counted, with this warning.
    not_analysed: Option<String>,
    /// The first entry after an end-of-archive marker.
    after_end: bool,
    /// Of a hard link: its target, by each header that gives one to some
    /// reader.
    links: Vec<Vec<u8>>,
    /// The target of a symbolic link.
    symbolic: Option<Vec<u8>>,
}

/// A tar stream, one header at a time; between headers it reads as the
/// current member's data. `tar` parses the header fields, but not the
/// stream: its errors quote header bytes, which are a member's bytes where
/// the header before understates a size (so a private key's body reached a
/// warning), and it ends at the first block of zeros and takes the size of a
/// directory or a link for data, so that what followed was skipped unseen.
struct TarReader<R> {
    inner: R,
    /// Bytes read from `inner`.
    pos: u64,
    /// The current member's data not read yet, and the padding after it.
    data: u64,
    padding: u64,
    started: bool,
    /// An end-of-archive block (zeros) was read.
    ended: bool,
    global: GlobalNames,
    /// Bytes of `global` given to members so far.
    given: u64,
    /// An image layer: names are those that Go gives.
    layer: bool,
    /// Something that is no member and no name has a PEM header in it.
    pem: bool,
}

impl<R: Read> Read for TarReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let max = usize::try_from(self.data).map_or(buf.len(), |left| left.min(buf.len()));
        let n = self.inner.read(&mut buf[..max])?;
        self.data -= n as u64;
        self.pos += n as u64;
        Ok(n)
    }
}

impl<R: Read> TarReader<R> {
    fn new(inner: R, layer: bool) -> Self {
        let global = GlobalNames::default();
        TarReader { inner, pos: 0, data: 0, padding: 0, started: false, ended: false, global, given: 0, layer, pem: false }
    }

    /// Read past what is left of the current member. `false`: the stream
    /// ends inside its data (the padding of the last member may be missing).
    fn skip_member(&mut self) -> io::Result<bool> {
        let (data, padding) = (std::mem::take(&mut self.data), std::mem::take(&mut self.padding));
        let n = io::copy(&mut (&mut self.inner).take(data), &mut io::sink())?;
        let mut fill = Vec::new();
        (&mut self.inner).take(padding).read_to_end(&mut fill)?;
        self.pem |= has_pem(&fill);
        self.pos += n + fill.len() as u64;
        Ok(n >= data)
    }

    /// The next 512 bytes, or what is left of them at the end of the stream.
    fn block(&mut self) -> io::Result<Vec<u8>> {
        let mut block = Vec::with_capacity(512);
        (&mut self.inner).take(512).read_to_end(&mut block)?;
        self.pos += block.len() as u64;
        Ok(block)
    }

    /// The next header: `Ok(None)` at the end of the stream. Past an
    /// end-of-archive block, blocks of zeros are padding, and entries (two
    /// archives in one file, read by `tar -i`) are read on.
    fn header(&mut self) -> Result<Option<tar::Header>, Next> {
        let failed = |e: io::Error, pos: u64| Next::Stop(format!("stopped: {} at byte {pos}", read_error(&e)));
        match self.skip_member() {
            Ok(true) => {}
            Ok(false) => return Err(Next::Stop(format!("stopped: the archive ends inside a member at byte {}", self.pos))),
            Err(e) => return Err(failed(e, self.pos)),
        }
        loop {
            let at = self.pos;
            let block = self.block().map_err(|e| match self.started || self.ended {
                true => failed(e, at),
                false => Next::NotTar(read_error(&e).to_string()),
            })?;
            if block.iter().all(|&b| b == 0) {
                if block.len() < 512 {
                    let read = self.started || self.ended || block.is_empty();
                    return if read { Ok(None) } else { Err(Next::NotTar("too short".into())) };
                }
                self.ended = true;
                continue;
            }
            if !is_tar_header(&block) {
                return Err(match (self.started, self.ended) {
                    (_, true) => Next::Stop(format!("stopped: data after the end of the archive, at byte {at}, was not analysed")),
                    (true, false) => Next::Stop(format!("stopped: archive header checksum mismatch at byte {at}")),
                    (false, false) => Next::NotTar(format!("archive header checksum mismatch at byte {at}")),
                });
            }
            self.started = true;
            self.pem |= has_pem(&block);
            return Ok(Some(tar::Header::from_byte_slice(&block).clone()));
        }
    }

    /// The next entry, with GNU long names and PAX paths applied (each read
    /// within its cap), and every header charged against the entry cap of
    /// `budget`.
    fn next_entry(&mut self, budget: &mut Budget) -> Next {
        let (mut names, mut link, mut sparse, mut sparse_name, mut nul) = (Names::default(), Vec::new(), false, None, false);
        let mut extended = false;
        // A global header ends for Go what the headers before it say.
        let mut link_cleared = false;
        loop {
            let was_ended = std::mem::take(&mut self.ended);
            let header = match self.header() {
                Ok(Some(header)) => header,
                Ok(None) if extended => return Next::Stop("stopped: the archive ends after a long-name or PAX header".into()),
                Ok(None) => return Next::End,
                Err(next) => return next,
            };
            // Reported once: the marker stays read for the entries after it.
            let after_end = !was_ended && self.ended;
            self.ended |= was_ended;
            if let Err(e) = budget.charge_entry() {
                return Next::Stop(e.to_string());
            }
            let at = self.pos - 512;
            // An empty field is zero to GNU tar, Python and Go.
            let blank = header.as_bytes()[124..136].iter().all(|b| matches!(b, 0 | b' '));
            let Some(size) = blank.then_some(0).or_else(|| header.entry_size().ok()) else {
                return Next::Stop(format!("stopped: the size in the archive header at byte {at} is not a number"));
            };
            let kind = header.as_bytes()[156];
            // `X` is Solaris's `x`.
            let cap = match kind {
                b'x' | b'X' | b'g' => MAX_PAX_HEADER,
                b'L' | b'K' => MAX_LONG_NAME,
                _ => 0,
            };
            // Links, devices, directories and FIFOs have no data, whatever
            // size they give: Go (so container runtimes) and Python read
            // them so. GNU tar skips that many bytes for some of them.
            let has_data = !matches!(kind, b'1'..=b'6');
            if has_data {
                self.data = size;
                self.padding = size.wrapping_neg() % 512;
            }
            if cap > 0 {
                if size > cap {
                    return Next::Stop(format!("stopped: an extended header of {size} bytes is over the {cap}-byte cap"));
                }
                let mut data = Vec::new();
                match self.read_to_end(&mut data) {
                    Ok(n) if n as u64 == size => {}
                    Ok(_) => return Next::Stop("stopped: the archive ends inside an extended header".into()),
                    Err(e) => return Next::Stop(format!("stopped: {} at byte {}", read_error(&e), self.pos)),
                }
                self.pem |= has_pem(&data);
                if matches!(kind, b'L' | b'K') {
                    // A C string: every reader ends it at the first NUL.
                    data.truncate(archive::before_nul(&data).0.len());
                    if kind == b'K' {
                        link.push(data);
                    } else {
                        names.first = names.first.or_else(|| Some(data.clone()));
                        names.go_long = Some(data.clone());
                        names.long = Some(data);
                    }
                } else {
                    let Some(records) = parse_pax(&data) else { return Next::Stop("stopped: a malformed PAX header".into()) };
                    // A size here moves every header after it, and readers
                    // differ on which entry it applies to.
                    if records.size {
                        return Next::Stop("stopped: a PAX size record is not supported (members over 8 GiB are beyond every cap)".into());
                    }
                    if kind == b'g' {
                        if records.sparse {
                            return Next::Stop("stopped: a sparse record in a global PAX header is not supported".into());
                        }
                        // Not an extension of the next entry alone. Its other
                        // records (a comment, times) are of no interest.
                        self.global.last = records.path.clone();
                        self.global.any = records.path.or(self.global.any.take());
                        self.global.link = records.link;
                        self.global.nul |= records.nul;
                        (names.go_long, names.go_pax) = (None, None);
                        link_cleared = !link.is_empty();
                        continue;
                    }
                    names.first = names.first.or_else(|| records.path.clone());
                    names.go_pax = records.path.clone();
                    names.pax = records.path;
                    link.extend(records.link);
                    sparse |= records.sparse;
                    nul |= records.nul;
                    sparse_name = records.sparse_name.or(sparse_name);
                }
                extended = true;
                continue;
            }
            if kind == b'S' {
                return Next::Stop("stopped: GNU sparse members are not supported".into());
            }
            let not_analysed = if !has_data && size > 0 {
                Some(format!("a link, device or directory header that gives a size of {size}, which other readers skip as data"))
            } else if sparse {
                Some("a sparse member: its stored data was read without its holes".to_string())
            } else if nul || self.global.nul {
                Some(archive::NUL_IN_NAME.to_string())
            } else {
                None
            };
            let given = self.global.len();
            self.given += given;
            if self.given > MAX_GLOBAL_NAMES {
                return Next::Stop(format!("stopped: the names that global PAX headers give take more than {MAX_GLOBAL_NAMES} bytes"));
            }
            if let Err(e) = budget.charge_bytes(given) {
                return Next::Stop(e.to_string());
            }
            let (name, same) = names.resolve(&self.global, header.path_bytes().into_owned(), self.layer);
            let not_analysed = not_analysed.or_else(|| {
                (!same).then(|| "its extended headers give it a name that not all readers take: read under one of them".to_string())
            });
            // The header's own field has only the first 100 bytes of a target
            // that an extended header gives, and is then of no interest to
            // any reader: that made a link to nothing of it.
            let given = link.iter().any(|l| !l.is_empty());
            if !given || link_cleared || self.global.link.is_some() || link.iter().any(Vec::is_empty) {
                link.extend(self.global.link.clone());
                link.push(header.link_name_bytes().map(Cow::into_owned).unwrap_or_default());
            }
            let symbolic = (kind == b'2').then(|| link.iter().find(|l| !l.is_empty()).cloned()).flatten();
            let links = if kind == b'1' { link } else { Vec::new() };
            return Next::Entry(Head {
                raw: sparse_name.unwrap_or(name),
                links,
                symbolic,
                // POSIX: a type that is not known is read as a regular file.
                kind: match kind {
                    b'1' | b'2' => Kind::SymbolicLink,
                    b'5' => Kind::Dir,
                    b'3' | b'4' | b'6' => Kind::Special,
                    _ => Kind::File,
                },
                size: self.data,
                not_analysed,
                after_end,
            });
        }
    }
}

/// A regular member's data, read within the caps.
enum MemberData {
    Read(Vec<u8>),
    /// Over the text-member cap and not an artefact: not scanned.
    OverTextCap,
    /// Over the artefact cap: not read.
    OverArtefactCap(u64),
}

/// Read a member of `size` bytes: its first bytes, then the rest when it is
/// within the text-member cap, or within the artefact cap when its first bytes
/// are an artefact's, or its last ones those of a zip archive (a JAR behind a
/// start script).
fn read_member(entry: &mut impl Read, size: u64, limits: &Limits) -> io::Result<MemberData> {
    if size > limits.max_artefact_bytes {
        return Ok(MemberData::OverArtefactCap(size));
    }
    let head = usize::try_from(size).map_or(SNIFF_BYTES, |s| s.min(SNIFF_BYTES));
    let mut bytes = vec![0u8; head];
    entry.read_exact(&mut bytes)?;
    let large = size > limits.max_text_member_bytes && sniff(&bytes).is_none();
    let read = entry.read_to_end(&mut bytes);
    let whole = bytes.len() as u64 == size;
    match read {
        // Where the data ends is for the next header to say.
        _ if large && !(whole && archive::may_end_as_zip(&bytes)) => Ok(MemberData::OverTextCap),
        Ok(_) if whole => Ok(MemberData::Read(bytes)),
        Ok(_) => Err(io::ErrorKind::UnexpectedEof.into()),
        Err(e) => Err(e),
    }
}

/// What [`walk_tar`] leaves to its caller.
struct TarWalk {
    /// Every entry was read, each under the name that every reader gives it.
    whole: bool,
    /// What the hard links are to, as far as this tar says.
    links: Links,
}

/// Walk the tar `stream`, labelled `archive`, and hand every entry
/// (regular members with their bytes) to `visit`. `layer`: it is an image's.
/// Reaching a cap or a corrupt header is a warning, and at the artefact's cap
/// on findings the members that are left are counted. `kept`: the bytes of
/// names that are kept already for the hard links of an image's other layers.
/// `Err`: the first header is not a tar header (nothing was visited).
fn walk_tar(
    archive: &str,
    stream: Stream<'_>,
    layer: bool,
    kept: usize,
    session: &mut Session,
    visit: &mut dyn FnMut(TarEntry, &mut Session),
) -> Result<TarWalk, String> {
    let limits = *session.budget.limits();
    let meter = Meter::new(stream.compressed(), &session.budget);
    let mut charged = 0u64;
    let mut tar = TarReader::new(Metered { inner: stream.reader(&meter), meter: &meter }, layer);
    let mut whole = true;
    let mut warnings = Warnings::default();
    let mut over_text_cap = 0u64;
    let (mut links, mut left, mut entries) = (Links::new(kept), 0, 0);
    let stopped = loop {
        let head = match tar.next_entry(&mut session.budget) {
            Next::Entry(head) => head,
            Next::End => break None,
            Next::NotTar(why) => match meter.reason() {
                Some(reason) => break Some(reason),
                None => return Err(why),
            },
            Next::Stop(why) => break Some(meter.reason().unwrap_or(why)),
        };
        let path = normalize(&head.raw);
        // An entry without a name still has its data scanned.
        let label = label_of(archive, if path.is_empty() { "(unnamed)" } else { &path });
        if head.after_end {
            warnings.warn(session, archive, AFTER_END);
        }
        if let Some(why) = &head.not_analysed {
            warnings.skip(session, &label, 1, why);
            whole = false;
        }
        if !archive::keeps_file_name(shown(&path).as_bytes()) {
            warnings.skip(session, &label, 1, archive::NAME_NOT_KEPT);
        }
        let targets: Vec<String> = head.links.iter().map(|l| normalize(l)).collect();
        let skipped = links.add(entries, &path, head.kind, &targets);
        entries += 1;
        let mut bytes = None;
        let holds = head.kind == Kind::File && (!path.is_empty() || head.size > 0);
        if holds && session.full {
            left += 1;
        } else if holds {
            match read_member(&mut tar, head.size, &limits) {
                Ok(MemberData::Read(b)) => bytes = Some(b),
                Ok(MemberData::OverTextCap) => over_text_cap += 1,
                Ok(MemberData::OverArtefactCap(size)) => {
                    warnings.skip(session, &label, 1, LimitExceeded::Size { limit: limits.max_artefact_bytes, size })
                }
                Err(e) => {
                    let why = || format!("stopped: {} at byte {}", read_error(&e), tar.pos);
                    break Some(meter.reason().unwrap_or_else(why));
                }
            }
        }
        if let Err(e) = meter.sync(&mut charged, &mut session.budget) {
            break Some(e.to_string());
        }
        let warned = session.warnings.len();
        visit(TarEntry { path, label, bytes, links: targets, skipped, after_end: head.after_end }, session);
        warnings.absorb(session, warned);
        if let Err(e) = meter.sync(&mut charged, &mut session.budget) {
            break Some(e.to_string());
        }
    };
    // Charge what was read after the last entry (padding, the end blocks).
    let _ = meter.sync(&mut charged, &mut session.budget);
    if let Some(why) = stopped {
        warnings.skip(session, archive, 1, why);
        whole = false;
    }
    if over_text_cap > 0 {
        let cap = limits.max_text_member_bytes;
        warnings.skip(
            session,
            archive,
            over_text_cap as usize,
            format!("{over_text_cap} members over the {cap}-byte text cap were not scanned"),
        );
    }
    if left > 0 {
        warnings.skip(session, archive, left, format!("{left} {}", archive::NOT_NEEDED));
    }
    if tar.pem || meter.pem.get() {
        warnings.skip(session, archive, 1, PEM_IN_HEADERS);
    }
    warnings.finish(session, archive);
    Ok(TarWalk { whole, links })
}

/// What is done with a member under another name: the name, that of the member,
/// and its bytes.
type Visit<'a> = dyn FnMut(&OtherName, &str, Vec<u8>, &mut Session) + 'a;

/// Read the members `again` of the tar `stream` once more, and hand each to
/// `visit` for every other name that hard links give it: with that name, the
/// member's own path and its bytes. The stream was charged when it was walked;
/// what is scanned a second time is charged a second time.
fn read_again(archive: &str, stream: Stream<'_>, layer: bool, again: &Again, session: &mut Session, visit: &mut Visit<'_>) {
    let limits = *session.budget.limits();
    let mut left: usize = again.values().map(BTreeMap::len).sum();
    let mut own = Budget::new(limits);
    let meter = Meter::new(stream.compressed(), &own);
    let mut tar = TarReader::new(Metered { inner: stream.reader(&meter), meter: &meter }, layer);
    let mut warnings = Warnings::default();
    let mut n = 0;
    let why = 'entries: loop {
        if left == 0 {
            break String::new();
        }
        let Next::Entry(head) = tar.next_entry(&mut own) else { break meter.reason().unwrap_or_else(|| "the archive ends".into()) };
        let names = again.get(&n);
        n += 1;
        let Some(names) = names else { continue };
        let bytes = match read_member(&mut tar, head.size, &limits) {
            Ok(MemberData::Read(bytes)) if !names::goes_by_content(&bytes) => bytes,
            // Read by what it holds, or counted, when it was walked.
            Ok(_) => {
                left -= names.len();
                continue;
            }
            Err(e) => break meter.reason().unwrap_or_else(|| read_error(&e).into()),
        };
        let path = normalize(&head.raw);
        for name in names.values() {
            if session.full {
                break 'entries "the artefact is at its cap on findings".into();
            }
            // The name is copied and searched as well, and may be far longer.
            if let Err(e) = session.budget.charge_bytes((bytes.len() + name.path.len()) as u64) {
                break 'entries e.to_string();
            }
            left -= 1;
            let warned = session.warnings.len();
            visit(name, &path, bytes.clone(), session);
            warnings.absorb(session, warned);
        }
    };
    if left > 0 {
        warnings.skip(session, archive, left, format!("{left} hard links were not read by the rules for their names: {why}"));
    }
    warnings.finish(session, archive);
}

/// The findings so far, by the member that they are in.
fn by_member(findings: &[Finding]) -> BTreeMap<String, Vec<usize>> {
    let mut out: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, f) in findings.iter().enumerate() {
        out.entry(f.location.path.clone()).or_default().push(i);
    }
    out
}

/// Of the findings from `start` on, those of a member that was read under the
/// name of a link, keep what the member's own name did not lead to (a private
/// key is one, however many names it has), and say what they are.
fn keep_new(findings: &mut Vec<Finding>, start: usize, own: Option<&Vec<usize>>, target: &str) {
    let what = |f: &Finding| (f.detector.clone(), f.location.line, f.evidence.clone());
    let known: BTreeSet<_> = own.into_iter().flatten().filter_map(|&i| findings.get(i)).map(what).collect();
    let added = findings.split_off(start);
    findings.extend(added.into_iter().filter(|f| !known.contains(&what(f))).map(|mut f| {
        f.notes.push(format!("a hard link to {}, whose name leads to other rules", &label_of("", target)[1..]));
        f
    }));
}

/// The warnings for hard links whose file was not read under their names, or
/// may not have been, with how many each is for.
fn unread_links(links: &Unresolved) -> Vec<(usize, String)> {
    let Unresolved { absent, unclear, over } = *links;
    let all = [
        (absent, format!("{absent} hard links to files that are not in the archive were not analysed")),
        (unclear, format!("{unclear} hard links whose file depends on symbolic links or on .. were not read by the rules for their names")),
        (over, format!("{over} hard links were not looked at: there are too many names")),
    ];
    all.into_iter().filter(|(n, _)| *n > 0).collect()
}

/// The warning for entries behind an end-of-archive marker, which are read.
const AFTER_END: &str = "entries after the end-of-archive marker were scanned too; most tar programs do not read them";

/// The regular members of an in-memory tar, without reading their data (for
/// an image tarball's blobs). Entries are capped as in a walk (on a budget of
/// its own, so a later walk is not charged twice).
#[derive(Default)]
struct TarIndex {
    /// Every regular member, in archive order.
    files: Vec<(String, Range<usize>)>,
    /// The last member of each name in `files`, as extracting would leave it.
    members: BTreeMap<String, Range<usize>>,
    /// Warnings about entries that were not read as a tar program would, or
    /// after the end marker, with how many parts each leaves not analysed.
    notes: Vec<(usize, String)>,
    /// Why the index stopped before the end, if it did.
    stopped: Option<String>,
    /// Hard links, whose names are in `members` too; those of `files` that
    /// they give another name are known by their place there.
    links: Links,
    /// Symbolic links and what they are to, as it is written.
    symbolic: BTreeMap<String, String>,
    /// The member that each symbolic link leads to, if it does ([`Self::lead`]).
    leads: BTreeMap<String, Option<Rc<str>>>,
    /// Devices and FIFOs, and hard links to them or to symbolic links.
    special: usize,
}

impl TarIndex {
    fn report(&self, archive: &str, session: &mut Session) {
        let mut warnings = Warnings::default();
        for (count, note) in &self.notes {
            warnings.skip(session, archive, *count, note);
        }
        if let Some(why) = &self.stopped {
            warnings.skip(session, archive, 1, why);
        }
        warnings.finish(session, archive);
    }

    /// At the end of the tar: what is known of the links that came too early,
    /// and where symbolic links lead.
    fn close(mut self) -> TarIndex {
        self.notes.extend(unread_links(&names::resolve(&mut [("".into(), &mut self.links)])));
        for path in self.links.early() {
            if let Some((_, range)) = self.links.file(path).and_then(|file| self.files.get(file)) {
                self.members.entry(path.to_string()).or_insert_with(|| range.clone());
            }
        }
        self.lead();
        self
    }

    /// Find the member that each symbolic link leads to. What a link says is
    /// taken apart once, however many others lead to it: with a target of 60 KB,
    /// 8,000 links in 50 KB of gzip took 7 seconds.
    fn lead(&mut self) {
        /// Links followed one after the other, the first one included.
        const MAX_STEPS: usize = 7;
        enum Step {
            Member(Rc<str>),
            /// Another link, by its place in the list.
            Link(usize),
            Nowhere,
        }
        let places: BTreeMap<&str, usize> = self.symbolic.keys().map(String::as_str).zip(0..).collect();
        let step = |(path, target): (&String, &String)| match beside(path, target) {
            Some(to) if self.members.contains_key(&to) => Step::Member(to.into()),
            Some(to) => places.get(to.as_str()).map_or(Step::Nowhere, |&place| Step::Link(place)),
            None => Step::Nowhere,
        };
        let steps: Vec<Step> = self.symbolic.iter().map(step).collect();
        let end = |mut place: usize| {
            for _ in 0..MAX_STEPS {
                match &steps[place] {
                    Step::Member(path) => return Some(path.clone()),
                    Step::Link(next) => place = *next,
                    Step::Nowhere => return None,
                }
            }
            None
        };
        self.leads = self.symbolic.keys().enumerate().map(|(place, path)| (path.clone(), end(place))).collect();
    }

    /// The member that `path` is, or that the symbolic link there leads to.
    fn follow<'a>(&'a self, path: &'a str) -> Option<&'a str> {
        match self.members.contains_key(path) {
            true => Some(path),
            false => self.leads.get(path)?.as_deref(),
        }
    }
}

/// The path that a symbolic link at `path` to `target` leads to. `None`: out of
/// the archive.
fn beside(path: &str, target: &str) -> Option<String> {
    if target.starts_with('/') {
        return None;
    }
    let dir = path.rsplit_once('/').map_or("", |(dir, _)| dir);
    let mut parts: Vec<&str> = dir.split('/').filter(|p| !p.is_empty()).collect();
    for part in target.split('/').filter(|p| !p.is_empty() && *p != ".") {
        match part {
            ".." => _ = parts.pop()?,
            _ => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

fn index_tar(bytes: &[u8], limits: &Limits) -> Result<TarIndex, String> {
    let mut budget = Budget::new(*limits);
    let mut tar = TarReader::new(bytes, false);
    let mut index = TarIndex::default();
    loop {
        let next = tar.next_entry(&mut budget);
        let head = match next {
            Next::Entry(head) => head,
            Next::NotTar(why) => return Err(why),
            Next::End | Next::Stop(_) => {
                if let Next::Stop(why) = next {
                    index.stopped = Some(why);
                }
                if tar.pem {
                    index.notes.push((1, PEM_IN_HEADERS.to_string()));
                }
                return Ok(index.close());
            }
        };
        if head.after_end {
            index.notes.push((0, AFTER_END.to_string()));
        }
        index.notes.extend(head.not_analysed.map(|why| (1, why)));
        // A member that runs past the end is what the next header reports.
        let start = usize::try_from(tar.pos).unwrap_or(usize::MAX);
        let end = usize::try_from(head.size).ok().and_then(|len| start.checked_add(len)).filter(|&end| end <= bytes.len());
        let path = normalize(&head.raw);
        let targets: Vec<String> = head.links.iter().map(|l| normalize(l)).collect();
        let is_file = end.is_some() && targets.is_empty() && head.kind == Kind::File;
        // One that runs past the end is no file.
        let kind = if head.kind == Kind::File && !is_file { Kind::Special } else { head.kind };
        let skipped = index.links.add(index.files.len(), &path, kind, &targets);
        index.members.remove(&path);
        index.symbolic.remove(&path);
        if let Some(target) = &head.symbolic {
            index.symbolic.insert(path, key(target));
        } else if let Some(end) = end.filter(|_| is_file) {
            index.members.insert(path.clone(), start..end);
            index.files.push((path, start..end));
        } else {
            index.special += usize::from(skipped && kind == head.kind);
            if let Some((_, range)) = index.links.file(&path).and_then(|file| index.files.get(file)) {
                index.members.insert(path, range.clone());
            }
        }
    }
}

// ------------------------------------------------------------------ images

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    /// An OCI image layout: `oci-layout`, `index.json`, `blobs/`.
    Oci,
    /// A legacy `docker save`: `manifest.json`, `<id>/layer.tar`.
    Docker,
}

fn detect(members: &BTreeMap<String, Range<usize>>) -> Option<Format> {
    if members.contains_key("oci-layout") && members.contains_key("index.json") {
        Some(Format::Oci)
    } else if members.contains_key("manifest.json") {
        Some(Format::Docker)
    } else {
        None
    }
}

/// Where an image's files are: an in-memory tarball, or a layout directory.
enum Source<'a> {
    Tar {
        bytes: &'a [u8],
        index: Box<TarIndex>,
    },
    /// The layout directory, by handle: every file is opened through it.
    Dir(cap_std::fs::Dir),
}

impl<'a> Source<'a> {
    /// The file at `path` (a name this module built: `index.json`,
    /// `blobs/<alg>/<encoded>` from a checked digest, or a checked docker
    /// save layer path), up to `cap` bytes.
    fn read(&self, path: &str, cap: u64) -> Result<Cow<'a, [u8]>, String> {
        match self {
            Source::Tar { bytes, index } => {
                let bytes: &'a [u8] = bytes;
                let range = index.members.get(path).ok_or_else(|| format!("{path} is not in the image"))?;
                let len = range.len() as u64;
                if len > cap {
                    return Err(format!("{path}: {}", LimitExceeded::Size { limit: cap, size: len }));
                }
                Ok(Cow::Borrowed(&bytes[range.clone()]))
            }
            Source::Dir(root) => read_layout_file(root, path, cap).map(Cow::Owned),
        }
    }

    /// Where the file at `path` is, if a symbolic link in a tarball leads
    /// there. In a directory none is followed.
    fn follow(&self, path: String) -> String {
        match self {
            Source::Tar { index, .. } => index.follow(&path).map(str::to_string).unwrap_or(path),
            Source::Dir(_) => path,
        }
    }

    /// Where the file at `path` starts in a tarball: the same for all names that
    /// hard links give it.
    fn place(&self, path: &str) -> Option<usize> {
        match self {
            Source::Tar { index, .. } => index.members.get(path).map(|range| range.start),
            Source::Dir(_) => None,
        }
    }

    fn contains(&self, path: &str) -> bool {
        match self {
            Source::Tar { index, .. } => index.members.contains_key(path),
            Source::Dir(root) => root.symlink_metadata(path).is_ok(),
        }
    }
}

/// Read `rel` under a layout directory. Every component must be a plain
/// name; each directory on the way is opened relative to the one before it
/// and the file relative to its directory, none of them following a link,
/// so nothing swapped in while the image is read can lead outside the
/// layout (AQ-08). A link anywhere is refused, never followed.
fn read_layout_file(root: &cap_std::fs::Dir, rel: &str, cap: u64) -> Result<Vec<u8>, String> {
    use cap_fs_ext::DirExt;
    let parts: Vec<&str> = rel.split('/').collect();
    if parts.iter().any(|p| p.is_empty() || *p == "." || *p == "..") {
        return Err(format!("{rel}: not a plain relative name"));
    }
    let refused = |e: std::io::Error| {
        #[cfg(unix)]
        if matches!(e.raw_os_error(), Some(libc::ENOTDIR) | Some(libc::ELOOP)) {
            return format!("{rel}: not a regular file in the layout (links are never followed)");
        }
        if e.kind() == std::io::ErrorKind::InvalidInput {
            return format!("{rel}: not a regular file in the layout (links are never followed)");
        }
        format!("{rel}: {}", clean(e))
    };
    let (name, dirs) = parts.split_last().expect("split gives at least one part");
    let mut owned;
    let mut dir = root;
    for part in dirs {
        owned = dir.open_dir_nofollow(part).map_err(refused)?;
        dir = &owned;
    }
    let (file, meta) = crate::fsread::open_regular_at(dir, std::ffi::OsStr::new(name)).map_err(refused)?;
    if meta.len() > cap {
        return Err(format!("{rel}: {}", LimitExceeded::Size { limit: cap, size: meta.len() }));
    }
    let mut out = Vec::new();
    if !crate::fsread::read_rest(&file, cap, &mut out).map_err(|e| format!("{rel}: {}", clean(e)))? {
        return Err(format!("{rel}: {}", LimitExceeded::Size { limit: cap, size: out.len() as u64 }));
    }
    Ok(out)
}

/// `blobs/<alg>/<encoded>` for a digest `<alg>:<encoded>` whose algorithm is
/// lowercase alphanumeric (at most 32 characters) and whose encoded part is
/// letters, digits, `=`, `_` or `-` (at most 128): never a `/` or `..`.
fn blob_path(digest: &str) -> Option<String> {
    let (alg, encoded) = digest.split_once(':')?;
    let alg_ok = (1..=32).contains(&alg.len()) && alg.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let enc_ok = (1..=128).contains(&encoded.len()) && encoded.bytes().all(|b| b.is_ascii_alphanumeric() || b"=_-".contains(&b));
    (alg_ok && enc_ok).then(|| format!("blobs/{alg}/{encoded}"))
}

/// A layer as an image's manifest names it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LayerRef {
    /// The layer's digest (`sha256:...`), or its path in a legacy docker save.
    label: String,
    /// Where its blob is in the [`Source`].
    path: String,
    /// The manifest (or an index above it) that names this layer did not
    /// match its own digest, so the list of layers is not verified (AQ-09).
    listed_unverified: bool,
}

/// An OCI index or manifest: only the descriptors' digests are kept. A
/// document may hold both lists, and both are followed: Docker and skopeo
/// tell an index from a manifest by its media type, not by what it holds.
#[derive(Deserialize)]
struct OciDoc {
    #[serde(default)]
    manifests: Option<Vec<Descriptor>>,
    #[serde(default)]
    layers: Option<Vec<Descriptor>>,
}

#[derive(Deserialize)]
struct Descriptor {
    #[serde(default)]
    digest: String,
}

/// One image of a docker save `manifest.json`: only its layer paths are kept.
#[derive(Deserialize)]
struct DockerImage {
    #[serde(rename = "Layers", default)]
    layers: Vec<String>,
}

/// Parse a manifest. The error names a position only: the parser's own text
/// quotes the document.
fn parse_json<T: for<'de> Deserialize<'de>>(bytes: &[u8], what: &str) -> Result<T, String> {
    serde_json::from_slice(bytes).map_err(|e| format!("{what} is not a readable image manifest (line {}, column {})", e.line(), e.column()))
}

/// The layers of each image in `src`, bottom layer first, from `index.json`
/// and from `manifest.json`: an archive may hold both, a reader follows one
/// of them, and they need not agree. `Err`: not an image (neither can be
/// read, or together they name no layer).
fn image_layers(src: &Source, image: &str, session: &mut Session) -> Result<Vec<Vec<LayerRef>>, String> {
    let mut warnings = Warnings::default();
    let oci = (src.contains("oci-layout") && src.contains("index.json")).then(|| oci_layers(src, image, session, &mut warnings));
    let docker = src.contains("manifest.json").then(|| docker_layers(src, image, session, &mut warnings));
    let mut images: Vec<Vec<LayerRef>> = Vec::new();
    let mut failed = None;
    for read in [oci, docker].into_iter().flatten() {
        match read {
            Ok(more) => {
                for layers in more {
                    if !images.contains(&layers) {
                        images.push(layers);
                    }
                }
            }
            Err(why) => failed = failed.or(Some(why)),
        }
    }
    let named = images.iter().any(|layers| !layers.is_empty());
    if let Some(why) = failed.as_ref().filter(|_| named) {
        warnings.skip(session, image, 1, why);
    }
    warnings.finish(session, image);
    if named {
        Ok(images)
    } else {
        Err(failed.unwrap_or_else(|| "it names no layer".into()))
    }
}

/// Scan `src` as a container image: the layers its manifests name, then
/// every other file it holds. `Err`: not an image, and nothing was scanned.
fn scan_as_image(image: &str, src: &Source, depth: u32, stats: &mut ScanStats, session: &mut Session) -> Result<Vec<Finding>, String> {
    let counted = session.not_analysed;
    let images = image_layers(src, image, session)?;
    let listed = session.not_analysed == counted;
    if let Err(e) = session.budget.check_depth(depth) {
        session.not_analysed(image, 1, e);
        return Ok(Vec::new());
    }
    let unreported = session.unreported;
    let mut findings = Vec::new();
    let read = scan_layers(image, src, &images, listed, depth, stats, session, &mut findings);
    scan_rest(image, src, &read, depth, stats, session, &mut findings);
    session.warn_unreported(image, unreported);
    Ok(findings)
}

fn oci_layers(src: &Source, image: &str, session: &mut Session, warnings: &mut Warnings) -> Result<Vec<Vec<LayerRef>>, String> {
    let index: OciDoc = parse_json(&src.read("index.json", MAX_JSON_BYTES)?, "index.json")?;
    // `bool`: an index above this descriptor did not match its digest.
    let mut queue: VecDeque<(Descriptor, u32, bool)> = VecDeque::new();
    let mut seen = BTreeSet::new();
    let mut images = Vec::new();
    let mut layer_refs = 0usize;
    let enqueue = |queue: &mut VecDeque<(Descriptor, u32, bool)>,
                   children: Vec<Descriptor>,
                   depth: u32,
                   unverified: bool,
                   warnings: &mut Warnings,
                   session: &mut Session| {
        let all = children.len();
        for (i, d) in children.into_iter().enumerate() {
            if queue.len() >= MAX_MANIFESTS {
                warnings.skip(session, image, all - i, format!("skipped manifests past the first {MAX_MANIFESTS}"));
                break;
            }
            queue.push_back((d, depth, unverified));
        }
    };
    enqueue(&mut queue, index.manifests.unwrap_or_default(), 1, false, warnings, session);
    let mut followed = 0usize;
    'manifests: while let Some((descriptor, depth, parent_unverified)) = queue.pop_front() {
        let Some(path) = blob_path(&descriptor.digest) else {
            warnings.skip(session, image, 1, "skipped a manifest whose digest is not algorithm:encoded");
            continue;
        };
        if !seen.insert(path.clone()) {
            continue;
        }
        followed += 1;
        if followed > MAX_MANIFESTS {
            warnings.skip(session, image, 1, format!("stopped: more than {MAX_MANIFESTS} manifests"));
            break;
        }
        let label = format!("{image}!{}", descriptor.digest);
        let bytes = match src.read(&path, MAX_JSON_BYTES) {
            Ok(bytes) => bytes,
            Err(why) => {
                warnings.skip(session, &label, 1, format!("skipped a manifest: {why}"));
                continue;
            }
        };
        // A manifest or index that does not match its digest is still
        // followed, but every layer it names is labelled unverified (AQ-09).
        let mismatch = digest_mismatch(&descriptor.digest, |alg| super::digest::hex(alg, &bytes));
        if let Some(why) = &mismatch {
            warnings.skip(session, &label, 1, format!("{why}; manifest followed, the layers it names labelled unverified"));
        }
        let unverified = parent_unverified || mismatch.is_some();
        let doc: OciDoc = match parse_json(&bytes, "the manifest") {
            Ok(doc) => doc,
            Err(why) => {
                warnings.skip(session, &label, 1, format!("skipped a manifest: {why}"));
                continue;
            }
        };
        if doc.manifests.is_none() && doc.layers.is_none() {
            warnings.skip(session, &label, 1, "skipped a manifest that lists neither manifests nor layers");
            continue;
        }
        if let Some(children) = doc.manifests {
            if depth >= MAX_INDEX_DEPTH {
                warnings.skip(session, &label, 1, format!("skipped an index nested more than {MAX_INDEX_DEPTH} deep"));
            } else {
                enqueue(&mut queue, children, depth + 1, unverified, warnings, session);
            }
        }
        let Some(descriptors) = doc.layers else { continue };
        let mut layers = Vec::new();
        for d in descriptors {
            layer_refs += 1;
            if layer_refs > MAX_LAYERS {
                warnings.skip(session, image, 1, format!("stopped: more than {MAX_LAYERS} layer references"));
                images.push(layers);
                break 'manifests;
            }
            match blob_path(&d.digest) {
                Some(path) => layers.push(LayerRef { label: d.digest, path, listed_unverified: unverified }),
                None => warnings.skip(session, &label, 1, "skipped a layer whose digest is not algorithm:encoded"),
            }
        }
        images.push(layers);
    }
    Ok(images)
}

fn docker_layers(src: &Source, image: &str, session: &mut Session, warnings: &mut Warnings) -> Result<Vec<Vec<LayerRef>>, String> {
    let list: Vec<DockerImage> = parse_json(&src.read("manifest.json", MAX_JSON_BYTES)?, "manifest.json")?;
    let mut images = Vec::new();
    let mut layer_refs = 0usize;
    for (i, entry) in list.into_iter().enumerate() {
        if i >= MAX_MANIFESTS {
            warnings.skip(session, image, 1, format!("stopped: more than {MAX_MANIFESTS} images in manifest.json"));
            break;
        }
        let mut layers = Vec::new();
        for raw in entry.layers {
            layer_refs += 1;
            if layer_refs > MAX_LAYERS {
                warnings.skip(session, image, 1, format!("stopped: more than {MAX_LAYERS} layer references"));
                break;
            }
            let path = normalize(raw.as_bytes());
            // A control character would reach the warnings and finding
            // locations this path is written to, and with a `:` or `!` the
            // path could pass there for a checked digest or for a member.
            let plain = !path.contains(|c: char| c == ':' || is_byte(c) || archive::unprintable(c));
            if path.is_empty() || path.len() > MAX_LAYER_PATH || path.split('/').any(|p| p == "..") || !plain {
                warnings.skip(session, image, 1, "skipped a layer whose path is not a plain relative name");
                continue;
            }
            // Old versions of Docker have a layer that several images share
            // in the archive once, with symbolic links to it.
            let path = src.follow(path);
            let label = path
                .strip_prefix("blobs/")
                .and_then(|rest| rest.split_once('/'))
                .map(|(alg, enc)| format!("{alg}:{enc}"))
                .filter(|digest| blob_path(digest).as_deref() == Some(path.as_str()))
                .unwrap_or_else(|| path.clone());
            layers.push(LayerRef { label, path, listed_unverified: false });
        }
        images.push(layers);
    }
    if !images.iter().flatten().any(|l| src.contains(&l.path)) {
        return Err("manifest.json names no layer the archive holds".into());
    }
    Ok(images)
}

/// A whiteout entry (OCI image spec, "Whiteouts").
#[derive(Debug, PartialEq, Eq)]
enum Whiteout<'p> {
    /// `.wh.<name>`: `<dir>/<name>` is deleted.
    Delete(String),
    /// `.wh..wh..opq`: the directory's contents from lower layers are hidden.
    Opaque(&'p str),
}

fn whiteout(path: &str) -> Option<Whiteout<'_>> {
    let (dir, base) = path.rsplit_once('/').unwrap_or(("", path));
    if base == ".wh..wh..opq" {
        return Some(Whiteout::Opaque(dir));
    }
    let name = base.strip_prefix(".wh.").filter(|n| !n.is_empty())?;
    Some(Whiteout::Delete(if dir.is_empty() { name.to_string() } else { format!("{dir}/{name}") }))
}

/// What a layer's entry hides in the layers below it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Effect {
    /// A whiteout of a path and what is under it.
    Delete(String),
    /// An opaque whiteout of what is under a directory.
    Opaque(String),
    /// Another entry at the path.
    Replace(String),
}

impl Effect {
    fn of(path: &str) -> Effect {
        match whiteout(path) {
            Some(Whiteout::Delete(target)) => Effect::Delete(target),
            Some(Whiteout::Opaque(dir)) => Effect::Opaque(dir.to_string()),
            None => Effect::Replace(path.to_string()),
        }
    }

    fn path(&self) -> &str {
        match self {
            Effect::Delete(p) | Effect::Opaque(p) | Effect::Replace(p) => p,
        }
    }

    /// The keys of `at` that this hides, in order.
    fn hidden<'a, 'k: 'a, T>(&self, at: &'a BTreeMap<&'k str, T>) -> impl Iterator<Item = &'k str> + 'a {
        let path = self.path();
        let own = at.get_key_value(path).filter(|_| !matches!(self, Effect::Opaque(_))).map(|(k, _)| *k);
        let under = (!matches!(self, Effect::Replace(_))).then(|| {
            let prefix = if path.is_empty() { String::new() } else { format!("{path}/") };
            let from = at.range::<str, _>((Bound::Included(prefix.as_str()), Bound::Unbounded));
            from.map(|(k, _)| *k).take_while(move |k| k.starts_with(&prefix))
        });
        own.into_iter().chain(under.into_iter().flatten())
    }

    fn describe(&self, by: &str) -> String {
        match self {
            Effect::Delete(_) => format!("deleted by a whiteout in layer {by}"),
            Effect::Opaque(_) => format!("its directory is made opaque in layer {by}"),
            Effect::Replace(_) => format!("replaced in layer {by}"),
        }
    }
}

/// A layer that was read, once, however many images list it.
#[derive(Default)]
struct ReadLayer {
    label: String,
    /// The members with findings, and where these are.
    found: Vec<(Rc<str>, Range<usize>)>,
    effects: Vec<Effect>,
    /// Hard links: a name, and the name it is another one of.
    links: Vec<(String, String)>,
    /// What the names in it are of.
    names: Links,
    /// Every entry was read: of one that was not, nothing is known of what it
    /// hides or brings back.
    whole: bool,
}

/// What is known of a layer's blob. Hard links give one in a tarball any number
/// of names for the price of their headers, and each may be a layer: what costs
/// time and is not charged is found out once.
#[derive(Default)]
struct Blob {
    /// Its digests, by algorithm; `None` for one that is not checked.
    sums: BTreeMap<String, Option<String>>,
    /// `None`: it was not read yet.
    content: Option<Content>,
    /// Whether a zip archive is in it: its directory may be all of the blob.
    zip: Option<bool>,
}

enum Content {
    /// A tar, which is charged each time that it is walked.
    Tar,
    /// No bytes, or only zeros: a layer with nothing in it.
    Empty,
    /// See [`is_document`].
    Document,
    /// Neither: the warning.
    Unread(String),
}

impl Blob {
    fn sum(&mut self, alg: &str, bytes: &[u8]) -> Option<String> {
        self.sums.entry(alg.to_string()).or_insert_with(|| super::digest::hex(alg, bytes)).clone()
    }
}

/// Scan the layers of each image, bottom first, with members at `depth`. A
/// layer shared by several images is scanned once. `listed`: `images` name
/// every layer. Returns the layers that were looked at, by path.
#[allow(clippy::too_many_arguments)]
fn scan_layers(
    image: &str,
    src: &Source,
    images: &[Vec<LayerRef>],
    listed: bool,
    depth: u32,
    stats: &mut ScanStats,
    session: &mut Session,
    findings: &mut Vec<Finding>,
) -> BTreeMap<String, ReadLayer> {
    let mut read: BTreeMap<String, ReadLayer> = BTreeMap::new();
    let mut warnings = Warnings::default();
    let max = session.budget.limits().max_artefact_bytes;
    let (mut effect_bytes, mut link_bytes) = (0usize, 0usize);
    let mut documents: BTreeSet<String> = BTreeSet::new();
    let mut blobs: BTreeMap<usize, Blob> = BTreeMap::new();
    for layer in images.iter().flatten() {
        if read.contains_key(&layer.path) || documents.contains(&layer.path) {
            continue;
        }
        let mut done = ReadLayer { label: layer.label.clone(), ..ReadLayer::default() };
        let label = format!("{image}!{}", layer.label);
        let blob = src.read(&layer.path, max).and_then(|blob| {
            // A tarball's blobs are in memory already; a layout directory's
            // are read here, one after the other.
            if matches!(src, Source::Dir(_)) {
                session.budget.grow_artefact(blob.len() as u64);
                session.budget.charge_bytes(blob.len() as u64).map_err(|e| e.to_string())?;
            }
            Ok(blob)
        });
        let blob = match blob {
            Ok(blob) => blob,
            Err(why) => {
                warnings.skip(session, &label, 1, format!("skipped a layer: {why}"));
                read.insert(layer.path.clone(), done);
                continue;
            }
        };
        let mut own = Blob::default();
        let known = match src.place(&layer.path) {
            Some(at) => blobs.entry(at).or_default(),
            None => &mut own,
        };
        // The digest is checked against the bytes; a layer that does not
        // match is still scanned, under an `unverified:` label (AQ-09).
        if let Some((relabel, why)) = check_digest(&layer.label, |alg| known.sum(alg, &blob)) {
            warnings.skip(session, &label, 1, why);
            done.label = relabel;
        } else if layer.listed_unverified {
            done.label = format!("unverified:{}", layer.label);
        }
        let label = format!("{image}!{}", done.label);
        let mut seen = HashSet::new();
        let mut unread = false;
        let repeated = known.content.is_some();
        let mut visit = |entry: TarEntry, session: &mut Session| {
            let TarEntry { path, label, bytes, links, skipped, after_end } = entry;
            stats.skipped_links_and_special += usize::from(skipped);
            // What such an entry hides or brings back depends on the reader.
            unread |= after_end;
            if !path.is_empty() && effect_bytes < MAX_EFFECT_BYTES {
                let effect = Effect::of(&path);
                if !seen.contains(&effect) {
                    effect_bytes += effect.path().len() + std::mem::size_of::<Effect>();
                    seen.insert(effect.clone());
                    done.effects.push(effect);
                }
            }
            for target in links {
                if effect_bytes >= MAX_EFFECT_BYTES {
                    break;
                }
                effect_bytes += path.len() + target.len() + std::mem::size_of::<(String, String)>();
                done.links.push((path.clone(), target));
            }
            // A whiteout is an empty file; one that is not ships its content.
            let Some(bytes) = bytes.filter(|b| whiteout(&path).is_none() || !b.is_empty()) else { return };
            let start = findings.len();
            jar::scan_member(Member { label, bytes }, depth, stats, session, findings);
            if findings.len() > start {
                effect_bytes += path.len();
                done.found.push((path.into(), start..findings.len()));
            }
        };
        if known.content.is_none() && blob.iter().all(|&b| b == 0) {
            known.content = Some(Content::Empty);
        }
        if matches!(known.content, None | Some(Content::Tar)) {
            known.content = Some(match walk_layer(&label, &blob, link_bytes, session, &mut visit) {
                Ok(walk) => {
                    link_bytes = link_bytes.max(walk.links.bytes);
                    (done.whole, done.names) = (walk.whole && !unread, walk.links);
                    Content::Tar
                }
                Err(_) if is_document(&blob, session.budget.limits()) => Content::Document,
                Err(why) => Content::Unread(why),
            });
        }
        match &known.content {
            // An attestation (`docker buildx`): a JSON document that a
            // manifest lists as a layer, and no reader unpacks.
            Some(Content::Document) => {
                documents.insert(layer.path.clone());
                continue;
            }
            Some(Content::Unread(why)) => warnings.skip(session, &label, 1, format!("skipped a layer: {why}")),
            Some(Content::Empty) => done.whole = true,
            Some(Content::Tar) | None => {}
        }
        if *known.zip.get_or_insert_with(|| archive::holds_zip(&blob)) {
            // To look at the whole of it once more is charged too.
            let again = if repeated { blob.len() as u64 } else { 0 };
            if let Err(e) = session.budget.charge_bytes(again) {
                warnings.skip(session, &label, 1, e);
            } else {
                // For a gzip stream there is no index: it is no tar.
                let index = index_tar(&blob, session.budget.limits()).ok();
                let saved_depth = std::mem::replace(&mut session.depth, depth - 1);
                scan_beside(&label, &blob, index.as_ref(), stats, session, findings);
                session.depth = saved_depth;
            }
        }
        read.insert(layer.path.clone(), done);
    }
    scan_links(image, src, &mut read, depth, stats, session, &mut warnings, findings);
    if effect_bytes >= MAX_EFFECT_BYTES {
        // Without all effects a file could be noted as deleted that a later
        // layer brings back.
        warnings.warn(session, image, "too many files to tell which are in the final file system; no finding is noted as deleted");
    } else if listed {
        note_hidden(images, &mut read, &documents, findings);
    }
    warnings.finish(session, image);
    read
}

/// Scan the files that hard links in the layers give a name with other rules,
/// under that name: files of the same layer, and of all for a link that came
/// before any of its target's name.
#[allow(clippy::too_many_arguments)]
fn scan_links(
    image: &str,
    src: &Source,
    read: &mut BTreeMap<String, ReadLayer>,
    depth: u32,
    stats: &mut ScanStats,
    session: &mut Session,
    warnings: &mut Warnings,
    findings: &mut Vec<Finding>,
) {
    let mut layers: Vec<(Rc<str>, &mut Links)> = read.iter_mut().map(|(id, l)| (id.as_str().into(), &mut l.names)).collect();
    for (n, why) in unread_links(&names::resolve(&mut layers)) {
        warnings.skip(session, image, n, why);
    }
    let again: Vec<(String, Again)> = read
        .iter_mut()
        .filter(|(_, l)| !l.names.again.is_empty())
        .map(|(id, l)| (id.clone(), std::mem::take(&mut l.names.again)))
        .collect();
    let label = |read: &BTreeMap<String, ReadLayer>, id: &str| match read.get(id) {
        Some(layer) => format!("{image}!{}", layer.label),
        None => image.to_string(),
    };
    let found = if again.is_empty() { BTreeMap::new() } else { by_member(findings) };
    for (id, again) in again {
        let own = label(read, &id);
        let blob = match src.read(&id, session.budget.limits().max_artefact_bytes) {
            Ok(blob) => blob,
            Err(why) => {
                let n = again.values().map(BTreeMap::len).sum();
                warnings.skip(session, &own, n, format!("{n} hard links were not read by the rules for their names: {why}"));
                continue;
            }
        };
        read_again(&own, Stream::of(&blob), true, &again, session, &mut |other, target, bytes, session| {
            let layer = other.layer.as_deref().unwrap_or(&id);
            let member = Member { label: label_of(&label(read, layer), &other.path), bytes };
            let start = findings.len();
            jar::scan_member(member, depth, stats, session, findings);
            keep_new(findings, start, found.get(&label_of(&own, target)), target);
            if let Some(layer) = read.get_mut(layer).filter(|_| findings.len() > start) {
                layer.found.push((other.path.clone(), start..findings.len()));
            }
        });
    }
}

/// Whether a layer's blob is a JSON document. It is then scanned as a file, so
/// that one over the cap on those is not looked at: it is counted as a layer
/// that was not read.
fn is_document(blob: &[u8], limits: &Limits) -> bool {
    blob.len() as u64 <= limits.max_text_member_bytes
        && blob.trim_ascii_start().starts_with(b"{")
        && serde_json::from_slice::<serde::de::IgnoredAny>(blob).is_ok()
}

/// Note each finding whose file is in the final file system of no image that
/// has its layer: under no name, as a hard link gives a file another one, and
/// only where every layer was read. Of a file whose path goes through a
/// symbolic link nothing is said: it is under another path as well.
fn note_hidden(images: &[Vec<LayerRef>], read: &mut BTreeMap<String, ReadLayer>, documents: &BTreeSet<String>, findings: &mut [Finding]) {
    // Most entries hide nothing that was found: drop them once, before the
    // layers are applied image by image.
    let names = read.values().flat_map(|l| l.found.iter().map(|(p, _)| p.clone()).chain(l.links.iter().map(|(p, _)| p.as_str().into())));
    let names: BTreeSet<Rc<str>> = names.collect();
    let names: BTreeMap<&str, ()> = names.iter().map(|p| (&**p, ())).collect();
    for layer in read.values_mut() {
        layer.effects.retain(|e| e.hidden(&names).next().is_some());
    }
    let symbolic = names::Symbolic::of(read.values().map(|l| &l.names));
    for layer in read.values_mut() {
        layer.whole &= !layer.links.iter().any(|(_, target)| symbolic.redirects(target));
    }
    let read = &*read;
    let mut shown: BTreeSet<usize> = BTreeSet::new();
    // A file: where the findings in what one layer has under one name are.
    let mut files: Vec<(&ReadLayer, Vec<Range<usize>>)> = Vec::new();
    let mut files_of: BTreeMap<&str, BTreeMap<&str, usize>> = BTreeMap::new();
    for (id, layer) in read {
        let own = files_of.entry(id).or_default();
        for (path, range) in &layer.found {
            let file = *own.entry(&**path).or_insert_with(|| {
                files.push((layer, Vec::new()));
                if symbolic.redirects(path) {
                    shown.insert(files.len() - 1);
                }
                files.len() - 1
            });
            files[file].1.push(range.clone());
        }
    }
    let mut hidden: BTreeMap<usize, String> = BTreeMap::new();
    for image in images {
        let layers = || image.iter().filter(|l| !documents.contains(&l.path));
        if !layers().all(|l| read.get(&l.path).is_some_and(|l| l.whole)) {
            shown.extend(layers().filter_map(|l| files_of.get(l.path.as_str())).flat_map(|own| own.values().copied()));
            continue;
        }
        let mut visible: BTreeMap<&str, usize> = BTreeMap::new();
        for (j, layer) in image.iter().enumerate() {
            aegisq_core::clock::tick();
            // Of a layer listed twice only the last place matters: there it
            // brings back its files and hides again all it hid before.
            if image[j + 1..].iter().any(|l| l.path == layer.path) {
                continue;
            }
            let (Some(own), Some(layer)) = (files_of.get(layer.path.as_str()), read.get(&layer.path)) else { continue };
            let mut gone: BTreeMap<&str, usize> = BTreeMap::new();
            for effect in &layer.effects {
                aegisq_core::clock::tick();
                let keys: Vec<&str> = effect.hidden(&visible).collect();
                for key in keys {
                    if let Some(file) = visible.remove(key) {
                        gone.insert(key, file);
                        hidden.entry(file).or_insert_with(|| effect.describe(&layer.label));
                    }
                }
            }
            visible.extend(own.iter().map(|(name, file)| (*name, *file)));
            for (name, target) in &layer.links {
                // The order in the layer says whether the link is to the file
                // that this layer hides or to the one it brings: both count.
                shown.extend(gone.get(target.as_str()));
                if let Some(&file) = visible.get(target.as_str()) {
                    shown.extend(visible.insert(name, file).filter(|&before| before != file));
                }
            }
        }
        shown.extend(visible.into_values());
    }
    for (file, how) in hidden {
        if shown.contains(&file) {
            continue;
        }
        let (layer, ranges) = &files[file];
        let note = format!("not in the image's final file system ({how}), but still shipped in layer {}", layer.label);
        for f in ranges.iter().flat_map(|range| range.clone()) {
            findings[f].notes.push(note.clone());
        }
    }
}

/// Scan what an image holds besides its layers, as members of an archive:
/// its JSON documents, and whatever no manifest names (an unlisted layer, a
/// file someone added), which ships with it all the same.
fn scan_rest(
    image: &str,
    src: &Source,
    layers: &BTreeMap<String, ReadLayer>,
    depth: u32,
    stats: &mut ScanStats,
    session: &mut Session,
    findings: &mut Vec<Finding>,
) {
    let limits = *session.budget.limits();
    let mut warnings = Warnings::default();
    let mut links = 0;
    // `false`: the scan's budget is used up.
    let mut scan = |path: &str, data: Result<MemberData, String>, session: &mut Session| -> bool {
        let label = label_of(image, path);
        let why = match data {
            Ok(MemberData::Read(bytes)) => {
                if matches!(src, Source::Dir(_)) {
                    session.budget.grow_artefact(bytes.len() as u64);
                }
                if let Err(e) = session.budget.charge_bytes(bytes.len() as u64) {
                    warnings.skip(session, image, 1, e);
                    return false;
                }
                let warned = session.warnings.len();
                jar::scan_member(Member { label, bytes }, depth, stats, session, findings);
                warnings.absorb(session, warned);
                return true;
            }
            Ok(MemberData::OverTextCap) => format!("over the {}-byte text cap; not scanned", limits.max_text_member_bytes),
            Ok(MemberData::OverArtefactCap(size)) => LimitExceeded::Size { limit: limits.max_artefact_bytes, size }.to_string(),
            Err(why) => format!("skipped: {why}"),
        };
        warnings.skip(session, &label, 1, why);
        true
    };
    match src {
        Source::Tar { bytes, index } => {
            // A symbolic link to a member gives nothing that is not read.
            links = index.special + index.symbolic.keys().filter(|path| index.follow(path).is_none()).count();
            let read: BTreeSet<usize> = layers.keys().filter_map(|path| index.members.get(path)).map(|r| r.start).collect();
            for (path, range) in index.files.iter().filter(|(_, r)| !read.contains(&r.start)) {
                let mut data = &bytes[range.clone()];
                let data = read_member(&mut data, range.len() as u64, &limits).map_err(|e| read_error(&e).to_string());
                if !scan(path, data, session) {
                    break;
                }
            }
            // A layer is read by what it holds, whatever its name.
            let again = index.links.again.iter().filter_map(|(file, names)| Some((index.files.get(*file)?, names)));
            for ((_, range), names) in again.filter(|((_, r), _)| !read.contains(&r.start) && !names::goes_by_content(&bytes[r.clone()])) {
                for other in names.values() {
                    let data = read_member(&mut &bytes[range.clone()], range.len() as u64, &limits);
                    if !scan(&other.path, data.map_err(|e| read_error(&e).to_string()), session) {
                        break;
                    }
                }
            }
        }
        Source::Dir(root) => {
            let mut files = Vec::new();
            let listed = list_layout(root, "", 0, &mut session.budget, &mut files);
            for path in files.iter().filter(|p| !layers.contains_key(*p)) {
                let data = read_layout_file(root, path, limits.max_artefact_bytes).map(|b| match sniff(&b) {
                    None if b.len() as u64 > limits.max_text_member_bytes && !archive::may_end_as_zip(&b) => MemberData::OverTextCap,
                    _ => MemberData::Read(b),
                });
                if !scan(path, data, session) {
                    break;
                }
            }
            if let Err(why) = listed {
                warnings.skip(session, image, 1, format!("not every file of the layout was read: {why}"));
            }
        }
    }
    warnings.finish(session, image);
    stats.skipped_links_and_special += links;
}

/// The names of the files under `dir`, `prefix` below the layout's root, each
/// entry charged against the entry cap. Links are listed as files, so that
/// reading one is refused and counted.
fn list_layout(dir: &cap_std::fs::Dir, prefix: &str, depth: u32, budget: &mut Budget, out: &mut Vec<String>) -> Result<(), String> {
    use cap_fs_ext::DirExt;
    const DEEP: u32 = 16;
    let mut entries = Vec::new();
    for entry in dir.entries().map_err(clean)? {
        let entry = entry.map_err(clean)?;
        budget.charge_entry().map_err(|e| e.to_string())?;
        let name = entry.file_name().into_string().map_err(|_| "a name is not UTF-8")?;
        entries.push((name, entry.file_type().map_err(clean)?.is_dir()));
    }
    entries.sort();
    for (name, is_dir) in entries {
        let path = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
        if !is_dir {
            out.push(path);
        } else if depth >= DEEP {
            return Err(format!("directories nested more than {DEEP} deep"));
        } else {
            list_layout(&dir.open_dir_nofollow(&name).map_err(clean)?, &path, depth + 1, budget, out)?;
        }
    }
    Ok(())
}

/// Check a layer label that is a digest against the layer's bytes:
/// `None` when it matches, or when the label is a path (a legacy docker
/// save layer) and claims no digest; otherwise the label to use instead,
/// `unverified:<digest>`, and the warning to give (AQ-09). `sum` gives the
/// bytes' digest by an algorithm.
fn check_digest(label: &str, sum: impl FnOnce(&str) -> Option<String>) -> Option<(String, String)> {
    let why = digest_mismatch(label, sum)?;
    Some((format!("unverified:{label}"), format!("{why}; layer labelled unverified")))
}

/// Why bytes, whose digest `sum` gives, cannot be taken as the blob `digest` names (`the blob does
/// not match its digest`, or an algorithm that is not checked), or `None`
/// when they match or `digest` is not `algorithm:encoded` at all.
fn digest_mismatch(digest: &str, sum: impl FnOnce(&str) -> Option<String>) -> Option<String> {
    let (alg, encoded) = digest.split_once(':').filter(|_| blob_path(digest).is_some())?;
    match sum(alg) {
        None => Some(format!("digest algorithm '{alg}' is not checked")),
        Some(hex) => (hex != encoded).then(|| "the blob does not match its digest".to_string()),
    }
}

/// Walk one layer blob: a gzip-compressed or plain tar ([`walk_tar`]).
fn walk_layer(
    label: &str,
    blob: &[u8],
    kept: usize,
    session: &mut Session,
    visit: &mut dyn FnMut(TarEntry, &mut Session),
) -> Result<TarWalk, String> {
    if blob.starts_with(&ZSTD_MAGIC) {
        return Err("zstd-compressed layers are not supported".into());
    }
    let stream = Stream::of(blob);
    let what = if stream.compressed().is_some() { "gzip-compressed tar" } else { "tar" };
    walk_tar(label, stream, true, kept, session, visit).map_err(|why| format!("not a {what} ({why})"))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Write;
    use time::OffsetDateTime;

    fn session(limits: Limits) -> Session {
        let mut s = Session::new(OffsetDateTime::UNIX_EPOCH, false, limits);
        s.honor_suppressions = true;
        s.budget.start_artefact();
        s
    }

    pub(crate) enum E<'a> {
        File(&'a [u8]),
        Dir,
        Symlink(&'a str),
        Hardlink(&'a str),
    }

    /// A GNU tar of `(name, entry)`. Names up to 100 bytes are written into
    /// the header as given (`../`, absolute names included, which `tar`'s
    /// builder would refuse); longer ones get a GNU long-name entry.
    pub(crate) fn tar_of(entries: &[(&str, E)]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (name, e) in entries {
            let mut h = tar::Header::new_gnu();
            h.set_mode(0o644);
            h.set_mtime(0);
            let (kind, data): (tar::EntryType, &[u8]) = match e {
                E::File(d) => (tar::EntryType::Regular, d),
                E::Dir => (tar::EntryType::Directory, b""),
                E::Symlink(_) => (tar::EntryType::Symlink, b""),
                E::Hardlink(_) => (tar::EntryType::Link, b""),
            };
            h.set_entry_type(kind);
            h.set_size(data.len() as u64);
            if let E::Symlink(t) | E::Hardlink(t) = e {
                h.as_old_mut().linkname[..t.len()].copy_from_slice(t.as_bytes());
            }
            if name.len() <= 100 {
                h.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
                h.set_cksum();
                b.append(&h, data).unwrap();
            } else {
                b.append_data(&mut h, name, data).unwrap();
            }
        }
        b.into_inner().unwrap()
    }

    pub(crate) fn gz(bytes: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(bytes).unwrap();
        e.finish().unwrap()
    }

    fn digest(n: u8) -> String {
        format!("sha256:{}", format!("{n:02x}").repeat(32))
    }

    fn json(v: serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(&v).unwrap()
    }

    /// `sha256:<hex>` of `bytes`.
    pub(crate) fn sha256_of(bytes: &[u8]) -> String {
        format!("sha256:{}", crate::binary::digest::hex("sha256", bytes).unwrap())
    }

    /// An OCI layout tarball of `layers` (blobs as given, under their real
    /// digests), one manifest.
    pub(crate) fn oci_tar(layers: &[Vec<u8>]) -> Vec<u8> {
        let real: Vec<String> = layers.iter().map(|l| sha256_of(l)).collect();
        oci_tar_claiming(layers, &real)
    }

    /// As [`oci_tar`], with each layer stored under the digest given.
    pub(crate) fn oci_tar_claiming(layers: &[Vec<u8>], digests: &[String]) -> Vec<u8> {
        let mut blobs: Vec<(String, Vec<u8>)> = Vec::new();
        let mut descs = Vec::new();
        for (l, d) in layers.iter().zip(digests) {
            let d = d.clone();
            descs.push(serde_json::json!({"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": d, "size": l.len()}));
            blobs.push((d, l.clone()));
        }
        let manifest = json(serde_json::json!({"schemaVersion": 2, "layers": descs}));
        let md = sha256_of(&manifest);
        blobs.push((md.clone(), manifest));
        let index = json(serde_json::json!({"schemaVersion": 2, "manifests": [{"digest": md}]}));
        let mut entries: Vec<(String, Vec<u8>)> =
            vec![("oci-layout".into(), b"{\"imageLayoutVersion\":\"1.0.0\"}".to_vec()), ("index.json".into(), index)];
        for (d, b) in blobs {
            entries.push((format!("blobs/sha256/{}", &d[7..]), b));
        }
        let refs: Vec<(&str, E)> = entries.iter().map(|(n, b)| (n.as_str(), E::File(b))).collect();
        tar_of(&refs)
    }

    const KEY: &[u8] = b"-----BEGIN EC PRIVATE KEY-----\nQUVHSVNRLUZBS0UtSU4tTEFZRVI=\n-----END EC PRIVATE KEY-----\n";

    fn scan_bytes(name: &str, bytes: &[u8], s: &mut Session) -> Option<Scanned> {
        let kind = sniff(bytes).unwrap_or(ArtefactKind::Tar);
        scan(kind, name, bytes, &mut ScanStats::default(), s)
    }

    fn paths(found: &Scanned) -> Vec<&str> {
        found.findings.iter().map(|f| f.location.path.as_str()).collect()
    }

    #[test]
    fn a_plain_tar_and_a_gzip_tar_are_walked_in_memory() {
        let tar = tar_of(&[("conf/", E::Dir), ("conf/k.pem", E::File(KEY)), ("README", E::File(b"hello"))]);
        let mut s = session(Limits::default());
        let found = scan_bytes("a.tar", &tar, &mut s).expect("handled");
        assert_eq!(found.kind, "tar");
        assert_eq!(paths(&found), ["a.tar!conf/k.pem"]);
        assert!(s.warnings.is_empty(), "{:?}", s.warnings);
        let found = scan_bytes("a.tar.gz", &gz(&tar), &mut s).expect("handled");
        assert_eq!(found.kind, "gzip");
        assert_eq!(paths(&found), ["a.tar.gz!conf/k.pem"]);
        assert!(s.warnings.is_empty(), "{:?}", s.warnings);
        assert_eq!(s.depth, 0);
    }

    #[test]
    fn a_gzip_stream_without_a_tar_is_not_handled_and_a_corrupt_one_is_warned_about() {
        let mut s = session(Limits::default());
        assert!(scan_bytes("notes.txt.gz", &gz(b"-----BEGIN EC PRIVATE KEY-----\n"), &mut s).is_none());
        assert!(s.warnings.is_empty());
        let mut bad = gz(&tar_of(&[("k.pem", E::File(KEY))]));
        bad.truncate(12);
        assert!(scan_bytes("bad.tar.gz", &bad, &mut s).is_none());
        assert_eq!(s.warnings.len(), 1);
        assert!(s.warnings[0].starts_with("bad.tar.gz: not a readable gzip stream"), "{:?}", s.warnings);
    }

    #[test]
    fn header_checksums_are_verified() {
        let mut tar = tar_of(&[("k.pem", E::File(KEY)), ("b.pem", E::File(KEY))]);
        let mut s = session(Limits::default());
        // The first header: not a tar at all.
        let mut first = tar.clone();
        first[0] = b'x';
        assert!(scan_bytes("a.tar", &first, &mut s).is_none());
        assert!(s.warnings[0].starts_with("a.tar: not a readable tar archive (archive header checksum mismatch"), "{:?}", s.warnings);
        assert!(is_tar_block(&tar) && !is_tar_block(&first) && is_tar_block(&[0u8; 512]) && !is_tar_block(&[1u8; 100]));
        // The second header: the first member is reported, then a warning.
        let second = 512 + 512;
        tar[second] = b'x';
        let mut s = session(Limits::default());
        let found = scan_bytes("a.tar", &tar, &mut s).unwrap();
        assert_eq!(paths(&found), ["a.tar!k.pem"]);
        assert_eq!(s.warnings.len(), 1);
        assert!(s.warnings[0].starts_with("a.tar: stopped: archive header checksum mismatch"), "{:?}", s.warnings);
    }

    #[test]
    fn traversal_absolute_and_link_names_are_labels_and_nothing_is_written_or_followed() {
        let dir = tempfile::tempdir().unwrap();
        let before: Vec<_> = std::fs::read_dir(dir.path()).unwrap().flatten().map(|e| e.file_name()).collect();
        let tar = tar_of(&[
            ("../../escape.pem", E::File(KEY)),
            ("/etc/abs.pem", E::File(KEY)),
            ("./etc//./dot.pem", E::File(KEY)),
            ("rootfs", E::Symlink("/")),
            ("rootfs/etc/through-link.pem", E::File(KEY)),
            ("link.pem", E::Symlink("/etc/ssl/private/host.pem")),
            ("hard.pem", E::Hardlink("etc/abs.pem")),
        ]);
        let mut s = session(Limits::default());
        let found = scan_bytes("t.tar", &tar, &mut s).unwrap();
        assert_eq!(
            paths(&found),
            ["t.tar!../../escape.pem", "t.tar!etc/abs.pem", "t.tar!etc/dot.pem", "t.tar!rootfs/etc/through-link.pem"]
        );
        assert!(s.warnings.is_empty(), "{:?}", s.warnings);
        let after: Vec<_> = std::fs::read_dir(dir.path()).unwrap().flatten().map(|e| e.file_name()).collect();
        assert_eq!(before, after);
        assert!(!dir.path().join("../escape.pem").exists());
        assert!(normalize(b"/").is_empty() && normalize(b"a/../b") == "a/../b");
    }

    /// What GNU tar 1.35, Python 3.13 (`tarfile`) and Go (`archive/tar`) call
    /// the member `a` behind these headers. Where they do not all say the same,
    /// it is counted.
    #[test]
    fn names_are_those_that_the_readers_give() {
        let block = |name: &str, kind: u8, data: &[u8]| {
            let mut h = tar::Header::new_ustar();
            h.set_path(name).unwrap();
            h.set_entry_type(tar::EntryType::new(kind));
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            let mut out = [h.as_bytes(), data].concat();
            out.resize(out.len().next_multiple_of(512), 0);
            out
        };
        let pax = |kind: u8, record: &str| {
            let len = if record.len() < 7 { record.len() + 3 } else { record.len() + 4 };
            block("pax", kind, format!("{len} {record}\n").as_bytes())
        };
        type Headers<'a> = &'a [(u8, &'a str)];
        let cases: [(Headers, &str, &str, &str); 18] = [
            (&[(b'g', "path=G")], "G", "G", "a"),
            (&[(b'g', "path=G"), (b'x', "path=X")], "X", "X", "X"),
            (&[(b'g', "path=G"), (b'g', "uid=1")], "a", "G", "a"),
            (&[(b'g', "path=G"), (b'g', "path=H")], "H", "H", "a"),
            (&[(b'g', "path=G"), (b'g', "path=")], "a", "", "a"),
            (&[(b'g', "path=G"), (b'x', "path=")], "G", "", "a"),
            (&[(b'x', "path=")], "a", "", "a"),
            (&[(b'g', "path=G"), (b'L', "L")], "G", "L", "L"),
            (&[(b'x', "path=X"), (b'L', "L")], "X", "X", "L"),
            (&[(b'L', "L"), (b'x', "path=X")], "X", "L", "L"),
            (&[(b'x', "path=X"), (b'x', "path=Y")], "Y", "X", "Y"),
            (&[(b'x', "path=X"), (b'x', "uid=1")], "a", "X", "a"),
            (&[(b'x', "path=X"), (b'g', "path=G")], "X", "X", "a"),
            (&[(b'x', "uid=1"), (b'x', "path=X")], "X", "X", "X"),
            // A long name is a C string to all of them. Python keeps the NUL
            // of a PAX name, and Go refuses the archive.
            (&[(b'L', "L.py\0.txt")], "L.py", "L.py", "L.py"),
            (&[(b'L', "L.py\0.txt"), (b'x', "path=X")], "X", "L.py", "L.py"),
            (&[(b'x', "path=X.py\0.txt")], "X.py", "X.py\0.txt", "X.py"),
            (&[(b'g', "path=G.py\0.txt")], "G.py", "G.py\0.txt", "a"),
        ];
        for (headers, gnu, python, go) in cases {
            let mut bytes = Vec::new();
            for (kind, text) in headers {
                bytes.extend(if *kind == b'L' { block("long", b'L', format!("{text}\0").as_bytes()) } else { pax(*kind, text) });
            }
            bytes.extend(block("a", b'0', b"data"));
            for (layer, want) in [(false, gnu), (true, go)] {
                let mut tar = TarReader::new(&bytes[..], layer);
                let Next::Entry(head) = tar.next_entry(&mut Budget::new(Limits::default())) else { panic!("{headers:?}") };
                assert_eq!(String::from_utf8_lossy(&head.raw), want, "{headers:?} {layer}");
                assert_eq!(head.not_analysed.is_none(), gnu == python && gnu == go, "{headers:?} {layer}: {:?}", head.not_analysed);
            }
        }
    }

    #[test]
    fn a_gzip_layer_bomb_stops_at_the_ratio_and_the_budget() {
        let zeros = vec![0u8; 8 * 1024 * 1024];
        let tar = tar_of(&[("zeros.bin", E::File(&zeros)), ("k.pem", E::File(KEY))]);
        let bomb = gz(&tar);
        assert!((bomb.len() as u64) * 100 < tar.len() as u64, "a ratio bomb");
        let mut s = session(Limits::default());
        let found = scan_bytes("bomb.tar.gz", &bomb, &mut s).unwrap();
        assert!(found.findings.is_empty());
        assert_eq!(s.warnings.len(), 2, "{:?}", s.warnings);
        assert!(s.warnings[0].starts_with("bomb.tar.gz: stopped: the gzip stream inflates past 100:1 of its "), "{:?}", s.warnings);
        assert_eq!(s.warnings[1], "bomb.tar.gz: 1 members over the 2097152-byte text cap were not scanned");
        assert!(s.budget.decompressed() <= bomb.len() as u64 * 100);
        // The scan's decompressed-byte cap, with no ratio involved.
        let plain = tar_of(&[("a.pem", E::File(KEY)), ("big.bin", E::File(&zeros[..4096])), ("b.pem", E::File(KEY))]);
        let mut s = session(Limits { max_decompressed_bytes: 2048, ..Limits::default() });
        let found = scan_bytes("p.tar", &plain, &mut s).unwrap();
        assert_eq!(paths(&found), ["p.tar!a.pem"]);
        assert_eq!(s.warnings, ["p.tar: stopped: more than 2048 bytes decompressed in this scan"]);
        assert!(s.budget.decompressed() <= 2048);
    }

    #[test]
    fn entries_stop_at_the_cap_and_big_members_are_counted_not_read() {
        let names: Vec<String> = (0..50).map(|i| format!("f{i}")).collect();
        let entries: Vec<(&str, E)> = names.iter().map(|n| (n.as_str(), E::File(b"x"))).collect();
        let mut s = session(Limits { max_entries: 10, ..Limits::default() });
        assert!(scan_bytes("many.tar", &tar_of(&entries), &mut s).is_some());
        assert_eq!(s.warnings, ["many.tar: stopped: more than 10 entries in this artefact"]);

        let limits = Limits { max_text_member_bytes: 200, max_artefact_bytes: 4096, ..Limits::default() };
        let jar = archive::tests::zip_of(&[("k.pem", KEY, true)]);
        let tar = tar_of(&[("big.txt", E::File(&[b'a'; 300])), ("huge.bin", E::File(&[0u8; 5000])), ("app.jar", E::File(&jar))]);
        let mut s = session(limits);
        let found = scan_bytes("t.tar", &tar, &mut s).unwrap();
        assert_eq!(paths(&found), ["t.tar!app.jar!k.pem"], "a nested archive gets the artefact cap");
        assert_eq!(
            s.warnings,
            [
                "t.tar!huge.bin: skipped: 5000 bytes is over the 4096-byte cap",
                "t.tar: 1 members over the 200-byte text cap were not scanned"
            ]
        );
    }

    #[test]
    fn nesting_stops_at_the_depth_cap() {
        let mut inner = tar_of(&[("k.pem", E::File(KEY))]);
        for i in 0..6 {
            inner = tar_of(&[(&format!("level{i}.tar"), E::File(&inner))]);
        }
        let mut s = session(Limits::default());
        let found = scan_bytes("n.tar", &inner, &mut s).unwrap();
        assert!(found.findings.is_empty());
        assert_eq!(s.warnings.len(), 1, "{:?}", s.warnings);
        assert!(s.warnings[0].ends_with("skipped a member: archives nested more than 3 deep"), "{:?}", s.warnings);
        assert_eq!(s.depth, 0);
    }

    #[test]
    fn long_names_and_pax_paths_are_resolved_within_their_caps() {
        let long = format!("{}/key.pem", "d".repeat(150));
        let tar = tar_of(&[(long.as_str(), E::File(KEY))]);
        let mut s = session(Limits::default());
        let found = scan_bytes("l.tar", &tar, &mut s).unwrap();
        assert_eq!(paths(&found), [format!("l.tar!{long}")]);

        let mut b = tar::Builder::new(Vec::new());
        b.append_pax_extensions([("path", long.as_bytes())]).unwrap();
        let mut h = tar::Header::new_ustar();
        h.set_path("short.pem").unwrap();
        h.set_size(KEY.len() as u64);
        h.set_cksum();
        b.append(&h, KEY).unwrap();
        let pax = b.into_inner().unwrap();
        let found = scan_bytes("p.tar", &pax, &mut s).unwrap();
        assert_eq!(paths(&found), [format!("p.tar!{long}")]);
        assert!(s.warnings.is_empty(), "{:?}", s.warnings);

        // A PAX size record, an oversized long name, a malformed PAX header.
        let mut b = tar::Builder::new(Vec::new());
        b.append_pax_extensions([("size", &b"5"[..])]).unwrap();
        b.append(&h, KEY).unwrap();
        let mut s = session(Limits::default());
        assert!(scan_bytes("s.tar", &b.into_inner().unwrap(), &mut s).unwrap().findings.is_empty());
        assert!(s.warnings[0].starts_with("s.tar: stopped: a PAX size record is not supported"), "{:?}", s.warnings);

        let huge = "n".repeat(5000);
        let mut s = session(Limits::default());
        assert!(scan_bytes("h.tar", &tar_of(&[(huge.as_str(), E::File(KEY))]), &mut s).unwrap().findings.is_empty());
        assert_eq!(s.warnings, ["h.tar: stopped: an extended header of 5001 bytes is over the 4096-byte cap"]);

        assert_eq!(parse_pax(b"12 path=abc\n"), Some(Pax { path: Some(b"abc".to_vec()), ..Pax::default() }));
        for bad in [&b"99 path=abc\n"[..], b"3 x\n", b"path=abc\n", b"12 path=abcX", b"0 \n"] {
            assert_eq!(parse_pax(bad), None, "{:?}", String::from_utf8_lossy(bad));
        }
    }

    fn layer1() -> Vec<u8> {
        gz(&tar_of(&[
            ("etc/ssh/ssh_host_rsa_key", E::File(KEY)),
            ("opt/old/legacy.pem", E::File(KEY)),
            ("opt/cache/a.pem", E::File(KEY)),
            ("etc/nginx/k.pem", E::File(KEY)),
        ]))
    }

    fn layer2() -> Vec<u8> {
        gz(&tar_of(&[
            ("opt/old/.wh.legacy.pem", E::File(b"")),
            ("opt/cache/.wh..wh..opq", E::File(b"")),
            ("opt/cache/b.pem", E::File(KEY)),
            ("etc/nginx/k.pem", E::Symlink("/run/secrets/k.pem")),
        ]))
    }

    #[test]
    fn an_oci_layout_tarball_is_scanned_layer_by_layer_with_whiteouts_applied() {
        let image = oci_tar(&[layer1(), layer2()]);
        let mut s = session(Limits::default());
        let found = scan_bytes("img.tar", &image, &mut s).unwrap();
        assert_eq!(found.kind, "image");
        assert!(s.warnings.is_empty(), "{:?}", s.warnings);
        let (l1, l2) = (sha256_of(&layer1()), sha256_of(&layer2()));
        let rows: Vec<(String, Vec<String>)> = found.findings.iter().map(|f| (f.location.path.clone(), f.notes.clone())).collect();
        let hidden = |how: &str| format!("not in the image's final file system ({how}), but still shipped in layer {l1}");
        let row = |p: &str, n: Option<String>| {
            let f = found.findings.iter().find(|f| f.location.path == p).unwrap_or_else(|| panic!("{p}: {rows:?}"));
            let note = f.notes.iter().find(|n| n.starts_with("not in the image's final")).cloned();
            assert_eq!(note, n, "{p}: {rows:?}");
        };
        assert_eq!(rows.len(), 5, "{rows:?}");
        row(&format!("img.tar!{l1}!etc/ssh/ssh_host_rsa_key"), None);
        row(&format!("img.tar!{l1}!opt/old/legacy.pem"), Some(hidden(&format!("deleted by a whiteout in layer {l2}"))));
        row(&format!("img.tar!{l1}!opt/cache/a.pem"), Some(hidden(&format!("its directory is made opaque in layer {l2}"))));
        row(&format!("img.tar!{l1}!etc/nginx/k.pem"), Some(hidden(&format!("replaced in layer {l2}"))));
        row(&format!("img.tar!{l2}!opt/cache/b.pem"), None);
    }

    /// AQ-09: a layer's digest is checked against its bytes. A blob that
    /// does not match is still scanned (its files ship in the image), but
    /// labelled `unverified:` with a warning, so a report never names a
    /// digest the bytes do not have. The scanner used to take the digest
    /// from the manifest on trust.
    #[test]
    fn aq_09_a_layer_that_does_not_match_its_digest_is_labelled_unverified() {
        let (l1, l2) = (layer1(), layer2());
        let claimed = [digest(1), digest(2)];
        let image = oci_tar_claiming(&[l1.clone(), l2.clone()], &claimed);
        let mut s = session(Limits::default());
        let found = scan_bytes("img.tar", &image, &mut s).unwrap();
        assert!(found.findings.iter().all(|f| f.location.path.starts_with("img.tar!unverified:sha256:")), "{:?}", paths(&found));
        assert_eq!(s.warnings.len(), 2, "{:?}", s.warnings);
        assert!(s.warnings.iter().all(|w| w.contains("does not match its digest; layer labelled unverified")), "{:?}", s.warnings);

        let image = oci_tar(&[l1.clone(), l2]);
        let mut s = session(Limits::default());
        let found = scan_bytes("img.tar", &image, &mut s).unwrap();
        assert!(s.warnings.is_empty(), "{:?}", s.warnings);
        let real = sha256_of(&l1);
        assert!(found.findings.iter().any(|f| f.location.path.starts_with(&format!("img.tar!{real}!"))), "{:?}", paths(&found));
    }

    /// An OCI layout tarball whose manifest (and, with `nested`, an index
    /// above it) is stored under `digest(9)` (and `digest(8)`), which its
    /// bytes do not match; the layers are stored under their real digests.
    fn oci_tar_with_unmatched_manifest(layers: &[Vec<u8>], nested: bool) -> Vec<u8> {
        let descs: Vec<_> = layers.iter().map(|l| serde_json::json!({"digest": sha256_of(l), "size": l.len()})).collect();
        let manifest = json(serde_json::json!({"schemaVersion": 2, "layers": descs}));
        let mut blobs: Vec<(String, Vec<u8>)> = layers.iter().map(|l| (sha256_of(l), l.clone())).collect();
        blobs.push((digest(9), manifest));
        let top = if nested {
            let inner = json(serde_json::json!({"schemaVersion": 2, "manifests": [{"digest": digest(9)}]}));
            blobs.push((digest(8), inner));
            digest(8)
        } else {
            digest(9)
        };
        let index = json(serde_json::json!({"schemaVersion": 2, "manifests": [{"digest": top}]}));
        let mut entries: Vec<(String, Vec<u8>)> =
            vec![("oci-layout".into(), b"{\"imageLayoutVersion\":\"1.0.0\"}".to_vec()), ("index.json".into(), index)];
        for (d, b) in blobs {
            entries.push((format!("blobs/sha256/{}", &d[7..]), b));
        }
        let refs: Vec<(&str, E)> = entries.iter().map(|(n, b)| (n.as_str(), E::File(b))).collect();
        tar_of(&refs)
    }

    #[test]
    fn aq_09_the_layers_of_a_manifest_that_does_not_match_its_digest_are_unverified() {
        for nested in [false, true] {
            let image = oci_tar_with_unmatched_manifest(&[layer1(), layer2()], nested);
            let mut s = session(Limits::default());
            let found = scan_bytes("img.tar", &image, &mut s).unwrap();
            assert!(!found.findings.is_empty());
            assert!(
                found.findings.iter().all(|f| f.location.path.starts_with("img.tar!unverified:sha256:")),
                "nested {nested}: {:?}",
                paths(&found)
            );
            // A warning for each blob that does not match (the manifest, and
            // the index above it); none for the layers, which match theirs.
            assert_eq!(s.warnings.len(), if nested { 2 } else { 1 }, "nested {nested}: {:?}", s.warnings);
            assert_eq!(s.not_analysed, s.warnings.len(), "the blob that the digest names was not seen");
            assert!(s.warnings.iter().all(|w| w.contains("does not match its digest; manifest followed")), "{:?}", s.warnings);
        }
    }

    #[test]
    fn a_docker_save_tarball_is_scanned_with_its_layer_paths_as_labels() {
        let l1 = tar_of(&[("etc/k.pem", E::File(KEY))]);
        let l2 = tar_of(&[("etc/.wh.k.pem", E::File(b"")), ("app/k2.pem", E::File(KEY))]);
        let d2 = sha256_of(&l2);
        let b2 = format!("blobs/sha256/{}", &d2[7..]);
        let manifest = json(serde_json::json!([{"Config": "c.json", "Layers": ["aaa/layer.tar", b2.clone()]}]));
        let tar = tar_of(&[("aaa/layer.tar", E::File(&l1)), (b2.as_str(), E::File(&l2)), ("manifest.json", E::File(&manifest))]);
        let mut s = session(Limits::default());
        let found = scan_bytes("d.tar", &tar, &mut s).unwrap();
        assert_eq!(found.kind, "image");
        assert_eq!(paths(&found), ["d.tar!aaa/layer.tar!etc/k.pem".to_string(), format!("d.tar!{d2}!app/k2.pem")]);
        assert!(found.findings[0].notes.last().unwrap().contains(&format!("deleted by a whiteout in layer {d2}")));
        assert!(s.warnings.is_empty(), "{:?}", s.warnings);

        // A manifest.json that is not a docker save manifest: a plain tar.
        let tar = tar_of(&[("manifest.json", E::File(b"{\"name\": \"extension\"}")), ("k.pem", E::File(KEY))]);
        let found = scan_bytes("x.tar", &tar, &mut s).unwrap();
        assert_eq!(found.kind, "tar");
        assert_eq!(paths(&found), ["x.tar!k.pem"]);
    }

    #[test]
    fn digests_and_layer_paths_never_name_a_path_outside_the_blobs() {
        assert_eq!(blob_path(&digest(1)).unwrap(), format!("blobs/sha256/{}", "01".repeat(32)));
        for bad in ["sha256:../../etc/passwd", "../x:abc", "sha256:a/b", "SHA256:abc", "sha256:", ":abc", "nodigest", "sha256:a.b"] {
            assert_eq!(blob_path(bad), None, "{bad}");
        }
        let index = json(serde_json::json!({"manifests": [{"digest": "sha256:../../../etc/passwd"}]}));
        let tar = tar_of(&[("oci-layout", E::File(b"{}")), ("index.json", E::File(&index)), ("k.pem", E::File(KEY))]);
        let mut s = session(Limits::default());
        let found = scan_bytes("img.tar", &tar, &mut s).unwrap();
        // No layer is left, so it is not an image but a tar that holds a key.
        assert_eq!((found.kind, paths(&found)), ("tar", vec!["img.tar!k.pem"]));
        assert_eq!(s.warnings[0], "img.tar: skipped a manifest whose digest is not algorithm:encoded");
        assert_eq!((s.warnings.len(), s.not_analysed), (2, 1), "{:?}", s.warnings);
        let index = json(serde_json::json!({"manifests": [{"digest": 5}]}));
        let tar = tar_of(&[("oci-layout", E::File(b"{}")), ("index.json", E::File(&index)), ("k.pem", E::File(KEY))]);
        let mut s = session(Limits::default());
        let found = scan_bytes("bad.tar", &tar, &mut s).unwrap();
        assert_eq!(found.kind, "tar", "an unreadable index is scanned as a tar");
        assert!(
            s.warnings[0].starts_with("bad.tar: not a readable OCI image layout (index.json is not a readable image manifest"),
            "{:?}",
            s.warnings
        );

        let manifest = json(serde_json::json!([{"Layers": ["../../etc/shadow", "/abs/layer.tar"]}]));
        let tar = tar_of(&[("manifest.json", E::File(&manifest)), ("abs/layer.tar", E::File(&tar_of(&[("k.pem", E::File(KEY))])))]);
        let mut s = session(Limits::default());
        let found = scan_bytes("d.tar", &tar, &mut s).unwrap();
        assert_eq!(paths(&found), ["d.tar!abs/layer.tar!k.pem"], "a leading / is dropped; .. is refused");
        assert_eq!(s.warnings, ["d.tar: skipped a layer whose path is not a plain relative name"]);
    }

    /// Regression for an oci fuzz finding (campaign run 1): a layer path with
    /// a control character was repeated in a warning. The layer is refused,
    /// held or not, and counts as not analysed; what the archive holds under
    /// that name is scanned as any member that is not a layer.
    #[test]
    fn a_layer_path_with_a_control_character_is_refused_and_never_repeated() {
        for bad in ["a\u{c}b/layer.tar", "\u{1b}[2J.tar", "a\nb.tar", "a\u{85}b.tar"] {
            let layer = tar_of(&[("k.pem", E::File(KEY))]);
            let manifest = json(serde_json::json!([{"Layers": [bad, "ok.tar", "gone.tar"]}]));
            let tar = tar_of(&[("manifest.json", E::File(&manifest)), ("ok.tar", E::File(&layer)), (bad, E::File(&layer))]);
            let mut s = session(Limits::default());
            let found = scan_bytes("d.tar", &tar, &mut s).unwrap();
            let shown = bad.replace(char::is_control, "?");
            assert_eq!(paths(&found), ["d.tar!ok.tar!k.pem".to_string(), format!("d.tar!{shown}!k.pem")], "{bad:?}");
            assert_eq!(s.warnings[0], "d.tar: skipped a layer whose path is not a plain relative name", "{bad:?}");
            assert!(s.warnings.iter().all(|w| !w.contains(char::is_control)), "{:?}", s.warnings);
            assert_eq!(s.not_analysed, 2, "the refused layer and the missing one: {:?}", s.warnings);
        }
    }

    #[test]
    fn indexes_that_refer_to_themselves_or_nest_deeply_terminate() {
        let me = digest(0x11);
        let loop_index = json(serde_json::json!({"manifests": [{"digest": me}, {"digest": me}]}));
        let index = json(serde_json::json!({"manifests": [{"digest": me}]}));
        let blob = format!("blobs/sha256/{}", &me[7..]);
        let tar = tar_of(&[("oci-layout", E::File(b"{}")), ("index.json", E::File(&index)), (blob.as_str(), E::File(&loop_index))]);
        let mut s = session(Limits::default());
        let found = scan_bytes("loop.tar", &tar, &mut s).unwrap();
        assert_eq!(found.kind, "tar", "it names no layer");
        assert!(found.findings.is_empty());

        // 70 indexes, each naming the next under its real digest (built from
        // the last one up): the nesting cap stops it.
        let mut entries: Vec<(String, Vec<u8>)> = vec![("oci-layout".into(), b"{}".to_vec())];
        let mut next = json(serde_json::json!({"manifests": []}));
        for _ in 0..70 {
            let d = sha256_of(&next);
            entries.push((format!("blobs/sha256/{}", &d[7..]), next));
            next = json(serde_json::json!({"manifests": [{"digest": d}]}));
        }
        entries.push(("index.json".into(), next));
        let refs: Vec<(&str, E)> = entries.iter().map(|(n, b)| (n.as_str(), E::File(b))).collect();
        let mut s = session(Limits::default());
        assert!(scan_bytes("deep.tar", &tar_of(&refs), &mut s).unwrap().findings.is_empty());
        assert_eq!(s.warnings.len(), 2, "and that no layer is named: {:?}", s.warnings);
        assert!(s.warnings[0].contains("skipped an index nested more than 4 deep"), "{:?}", s.warnings);
    }

    #[test]
    fn unsupported_and_unreadable_layers_are_warnings() {
        let image = oci_tar(&[vec![0x28, 0xb5, 0x2f, 0xfd, 1, 2, 3], b"garbage that is not a tar".to_vec(), vec![0u8; 1024], layer2()]);
        let mut s = session(Limits::default());
        let found = scan_bytes("img.tar", &image, &mut s).unwrap();
        assert_eq!(found.findings.len(), 1);
        assert_eq!(s.warnings.len(), 2, "{:?}", s.warnings);
        assert!(s.warnings[0].ends_with("skipped a layer: zstd-compressed layers are not supported"), "{:?}", s.warnings);
        assert!(s.warnings[1].contains("skipped a layer: not a tar ("), "{:?}", s.warnings);
    }

    #[test]
    fn a_layout_directory_is_read_without_following_links() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let image = oci_tar(&[layer1(), layer2()]);
        let mut a = tar::Archive::new(image.as_slice());
        for entry in a.entries().unwrap() {
            let mut entry = entry.unwrap();
            let p = root.join(entry.path().unwrap());
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            entry.unpack(&p).unwrap();
        }
        let opts = ScanOptions { now: OffsetDateTime::UNIX_EPOCH, ..ScanOptions::default() };
        let r = scan_image(root, &opts).unwrap();
        assert_eq!(r.findings.len(), 5);
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        assert_eq!(r.stats.by_kind.get("image"), Some(&1));

        #[cfg(unix)]
        {
            // A blob replaced by a symbolic link is refused, not followed.
            let blob = root.join(format!("blobs/sha256/{}", &sha256_of(&layer1())[7..]));
            std::fs::remove_file(&blob).unwrap();
            std::os::unix::fs::symlink("/etc/passwd", &blob).unwrap();
            let r = scan_image(root, &opts).unwrap();
            assert_eq!(r.findings.len(), 1);
            assert!(
                r.warnings.iter().any(|w| w.contains("not a regular file in the layout (links are never followed)")),
                "{:?}",
                r.warnings
            );
            let dir = cap_std::fs::Dir::open_ambient_dir(root, cap_std::ambient_authority()).unwrap();
            assert!(read_layout_file(&dir, "../etc/passwd", 10).is_err());
            // A directory on the way replaced by a link is refused too.
            std::fs::rename(root.join("blobs"), root.join("blobs-moved")).unwrap();
            std::os::unix::fs::symlink(root.join("blobs-moved"), root.join("blobs")).unwrap();
            let err = read_layout_file(&dir, "blobs/sha256/x", 10).unwrap_err();
            assert!(err.contains("links are never followed"), "{err}");
        }

        let empty = tempfile::tempdir().unwrap();
        assert!(matches!(scan_image(empty.path(), &opts), Err(ImageError::NotAnImage { .. })));
        let file = empty.path().join("a.txt");
        std::fs::write(&file, "not an image").unwrap();
        assert!(matches!(scan_image(&file, &opts), Err(ImageError::NotAnImage { .. })));
        let gz_image = empty.path().join("img.tar.gz");
        std::fs::write(&gz_image, gz(&image)).unwrap();
        assert_eq!(scan_image(&gz_image, &opts).unwrap().findings.len(), 5);
    }

    #[test]
    fn only_local_paths_are_accepted_for_images() {
        for remote in ["https://registry.example/app:1.0", "docker://alpine:3.20", "oci://x", "alpine:3.20", "ghcr.io/org/app@sha256:abc"] {
            assert!(matches!(check_local(remote), Err(ImageError::Remote(_))), "{remote}");
        }
        assert!(matches!(check_local("no/such/image.tar"), Err(ImageError::NotFound(_))));
        let dir = tempfile::tempdir().unwrap();
        assert!(check_local(dir.path().to_str().unwrap()).is_ok());
    }

    #[test]
    fn whiteout_names() {
        assert_eq!(whiteout("a/.wh.b"), Some(Whiteout::Delete("a/b".into())));
        assert_eq!(whiteout(".wh.b"), Some(Whiteout::Delete("b".into())));
        assert_eq!(whiteout("a/b/.wh..wh..opq"), Some(Whiteout::Opaque("a/b")));
        assert_eq!(whiteout(".wh..wh..opq"), Some(Whiteout::Opaque("")));
        assert_eq!(whiteout("a/.wh."), None);
        assert_eq!(whiteout("a/b.wh.c"), None);
    }

    /// U3B-1: each link was followed for itself, and what every link on the way
    /// says was taken apart again.
    #[test]
    fn symbolic_links_lead_where_they_did_and_are_taken_apart_once() {
        let index = |links: &[(String, String)]| {
            let mut index = TarIndex::default();
            index.members.insert("a/layer.tar".into(), 0..1);
            index.members.insert("top.tar".into(), 1..2);
            index.symbolic.extend(links.iter().cloned());
            index.lead();
            index
        };
        let link = |path: &str, target: &str| (path.to_string(), target.to_string());
        // `c1` is one step away from the layer, and `c9` nine.
        let mut links: Vec<_> = (2..10).map(|i| link(&format!("c{i}"), &format!("c{}", i - 1))).collect();
        links.push(link("c1", "a/layer.tar"));
        for (path, target) in [
            ("b/up", "../a/layer.tar"),
            ("b/dots", ".././/a/./layer.tar"),
            ("b/through", "../a/nowhere/../layer.tar"),
            ("b/top", "../top.tar"),
            ("b/chain", "../c2"),
            ("b/out", "../../a/layer.tar"),
            ("absolute", "/a/layer.tar"),
            ("loop", "loop"),
            ("round", "trip"),
            ("trip", "round"),
            ("gone", "c/layer.tar"),
            ("directory", "a"),
            ("empty", ""),
        ] {
            links.push(link(path, target));
        }
        let all = index(&links);
        let layer = Some("a/layer.tar");
        for (path, want) in [
            ("a/layer.tar", layer),
            ("c1", layer),
            ("c7", layer),
            ("c8", None),
            ("c9", None),
            ("b/up", layer),
            ("b/dots", layer),
            ("b/through", layer),
            ("b/top", Some("top.tar")),
            ("b/chain", layer),
            ("b/out", None),
            ("absolute", None),
            ("loop", None),
            ("round", None),
            ("gone", None),
            ("directory", None),
            ("empty", None),
            ("no such link", None),
        ] {
            assert_eq!(all.follow(path), want, "{path}");
        }
        let make = |n: usize| {
            let mut links: Vec<_> = (0..5).map(|i| (format!("z{i}"), format!("{}z{}", "a/../".repeat(n), i + 1))).collect();
            links.push(("z5".into(), "a/layer.tar".into()));
            links.extend((0..n).map(|i| (format!("s{i}"), "z0".into())));
            links
        };
        crate::growth::assert_linear("symbolic links", 1000, make, |links| assert_eq!(index(links).follow("s1"), layer));
    }

    /// A `docker save` whose layers are all one blob, by hard links. `digests`:
    /// they are named by one, which is not the blob's.
    fn one_blob(blob: &[u8], layers: usize, digests: bool) -> Vec<u8> {
        let name = |i: usize| if digests { format!("blobs/sha256/{i:064x}") } else { format!("l{i}/layer.tar") };
        let names: Vec<String> = (0..layers).map(name).collect();
        let manifest = json(serde_json::json!([{ "Layers": names }]));
        let mut entries = vec![("manifest.json", E::File(&manifest)), (names[0].as_str(), E::File(blob))];
        entries.extend(names[1..].iter().map(|n| (n.as_str(), E::Hardlink(&names[0]))));
        tar_of(&entries)
    }

    /// X2-1: a blob was hashed, parsed as JSON and looked at for zeros under each
    /// of the 1,024 names that hard links gave it.
    #[test]
    fn a_blob_of_many_names_is_looked_at_once() {
        type Make<'a> = &'a dyn Fn(usize) -> Vec<u8>;
        let document = |n: usize| [&b"{\"a\":["[..], &b"1,".repeat(n / 2), b"1]}"].concat();
        let zeros = |n: usize| vec![0u8; n];
        // Text that is no document: it is hashed.
        let text = |n: usize| vec![b'x'; n];
        // A tar with an end that is late: whether it is empty was asked again.
        let end = |n: usize| [zeros(8 * n), vec![1]].concat();
        // To walk it as a tar is charged, so that ends at the budget. Whether it
        // is empty is found out before.
        let limits = Limits { max_decompressed_bytes: 1 << 20, ..Limits::default() };
        for digests in [false, true] {
            let parts: [(&str, Make, Limits); 4] = [
                ("document", &document, Limits::default()),
                ("zeros", &zeros, Limits::default()),
                ("text", &text, Limits::default()),
                ("end", &end, limits),
            ];
            for (what, part, limits) in parts {
                crate::growth::assert_linear(
                    what,
                    64,
                    |n| one_blob(&part(n * 1000), n, digests),
                    |tar| _ = scan_bytes("i.tar", tar, &mut session(limits)),
                );
            }
        }
    }

    #[test]
    fn each_name_of_a_blob_is_reported_as_before() {
        let not_analysed = |blob: &[u8], layers: usize, digests: bool| {
            let mut s = session(Limits::default());
            let found = scan_bytes("i.tar", &one_blob(blob, layers, digests), &mut s).unwrap();
            (found.findings.len(), s.not_analysed)
        };
        let document = json(serde_json::json!({ "key": std::str::from_utf8(KEY).unwrap() }));
        // Read as a file, once.
        assert_eq!(not_analysed(&document, 3, false), (1, 0));
        // None of the digests is the blob's.
        assert_eq!(not_analysed(&document, 3, true), (1, 3));
        assert_eq!(not_analysed(b"no tar", 3, false), (0, 3));
        assert_eq!(not_analysed(&[0; 2048], 3, false), (0, 0));
        assert_eq!(not_analysed(&tar_of(&[("k.pem", E::File(KEY))]), 3, false), (3, 0));
        // A zip archive as a layer is no tar, and still read under each name.
        let zip = archive::tests::zip_of(&[("k.pem", KEY, true)]);
        assert_eq!(not_analysed(&zip, 3, false), (3, 3));
        // Over the cap on text: counted, not parsed.
        let limits = Limits { max_text_member_bytes: 100, ..Limits::default() };
        assert!(is_document(&document[..], &Limits::default()) && !is_document(&document, &limits));
        let mut s = session(limits);
        scan_bytes("i.tar", &one_blob(&document, 2, false), &mut s).unwrap();
        assert_eq!(s.not_analysed, 2, "{:?}", s.warnings);
        // One name has the right digest.
        let right = format!("blobs/sha256/{}", &sha256_of(&document)[7..]);
        let wrong = format!("blobs/sha256/{:064x}", 1);
        let manifest = json(serde_json::json!([{ "Layers": [right.clone(), wrong.clone()] }]));
        let tar = tar_of(&[("manifest.json", E::File(&manifest)), (&right, E::File(&document)), (&wrong, E::Hardlink(&right))]);
        let mut s = session(Limits::default());
        scan_bytes("i.tar", &tar, &mut s).unwrap();
        assert_eq!(s.warnings.iter().filter(|w| w.contains("does not match its digest")).count(), 1, "{:?}", s.warnings);
    }

    /// U3A-4: a header of before POSIX has room for a key behind its fields.
    #[test]
    fn a_pem_header_in_the_block_of_a_header_is_counted() {
        let mut header = [0u8; 512];
        header[..5].copy_from_slice(b"a.txt");
        header[100..107].copy_from_slice(b"0000644");
        header[124..135].copy_from_slice(b"00000000001");
        header[156] = b'0';
        header[257..257 + 40].copy_from_slice(&KEY[..40]);
        let sum: u32 = header.iter().enumerate().map(|(i, &b)| if (148..156).contains(&i) { 32 } else { u32::from(b) }).sum();
        header[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        header[155] = b' ';
        let mut tar = [&header[..], b"x"].concat();
        tar.resize(2048, 0);
        for bytes in [tar.clone(), gz(&tar)] {
            let mut s = session(Limits::default());
            scan_bytes("v7.tar", &bytes, &mut s).unwrap();
            assert_eq!(s.not_analysed, 1, "{:?}", s.warnings);
            assert!(s.warnings[0].contains("a PEM header in the headers"), "{:?}", s.warnings);
        }
    }

    /// RA-1: a long name ends at its first NUL, and what is behind it is in no
    /// name and in no file.
    #[test]
    fn a_pem_header_behind_a_long_name_is_counted() {
        for kind in [tar::EntryType::GNULongName, tar::EntryType::GNULongLink] {
            for (behind, counted) in [(&KEY[..40], 1), (&b"nothing of interest"[..], 0)] {
                let mut b = tar::Builder::new(Vec::new());
                let data = [b"a.txt\0", behind].concat();
                for (kind, path, data) in [(kind, "././@LongLink", &data[..]), (tar::EntryType::Regular, "a.txt", b"x")] {
                    let mut h = tar::Header::new_gnu();
                    h.set_entry_type(kind);
                    h.set_path(path).unwrap();
                    h.set_size(data.len() as u64);
                    h.set_cksum();
                    b.append(&h, data).unwrap();
                }
                let mut s = session(Limits::default());
                scan_bytes("l.tar", &b.into_inner().unwrap(), &mut s).unwrap();
                assert_eq!(s.not_analysed, counted, "{kind:?} {:?}", s.warnings);
            }
        }
    }
}
