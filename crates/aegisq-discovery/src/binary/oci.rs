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
//! `unverified:`. The top `index.json` has no digest to check against, and
//! a legacy `docker save` names its layers by path, so neither is checked.
//!
//! Each layer (gzip through `flate2`'s pure-Rust backend, or plain tar) is
//! walked as a stream, never extracted: the scan's [`Budget`] is charged for
//! every byte the stream yields (so a gzip bomb stops at the scan's
//! decompressed-byte cap) and a gzip stream may not inflate past the 100:1
//! ratio of its compressed size. Every header's checksum is verified (by
//! `tar`), GNU long names are read up to 4 KiB and PAX headers up to 64 KiB;
//! a PAX `size` record or a GNU sparse member stops the walk with a warning
//! (AegisQ would otherwise read the member's data at a different offset than
//! other tar readers). Member names are labels only
//! (`image.tar!sha256:<layer>!etc/ssh/ssh_host_ed25519_key`), with control
//! characters replaced and their length capped; they are never joined to a
//! file-system path. Symbolic and hard links are recorded in the layer model
//! (a link replaces what was at its path) but never followed.
//!
//! Each regular member is read up to the text-member cap (2 MiB), or the
//! artefact cap (64 MiB) when its first bytes are an artefact's (a nested
//! JAR, an executable, a tar), and goes through `jar::scan_member`: class
//! files, key stores by magic, and the rules for files on disk (so PEM keys,
//! including `/etc/ssh/ssh_host_*_key`, are reported by header only, and
//! nested JARs and ELF/PE files go through their modules). An image counts as
//! one archive around its files: a file in a layer is at depth 1, a class
//! file in a JAR in a layer at depth 2.
//!
//! Whiteouts are applied logically: a finding from a layer whose file a
//! later layer deletes (`.wh.<name>`, or `.wh..wh..opq` for a directory) or
//! replaces is kept, with a note that the file is not in the final file
//! system but still ships in its layer. AI assets ([`scan_image_with_ai`],
//! `aegisq scan --ai --image`) come from the same members through the same
//! path, but get no such note yet.

use super::archive::{self, clean, Member, Warnings};
use super::{jar, sniff, ArtefactKind, Budget, LimitExceeded, Limits, Scanned, Session, SNIFF_BYTES};
use crate::{ScanOptions, ScanResult, ScanStats};
use aegisq_core::Finding;
use flate2::read::GzDecoder;
use serde::Deserialize;
use std::borrow::Cow;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{self, Read};
use std::ops::{Bound, Range};
use std::path::{Path, PathBuf};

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
/// Members of an image tarball with longer names are not indexed (no blob or
/// layer path is this long).
const MAX_INDEXED_NAME: usize = 256;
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

    let mut session = Session::new(opts.now, opts.syntax_analysis, opts.limits);
    session.honor_suppressions = opts.honor_suppressions;
    session.include_tfstate = opts.include_tfstate;
    session.ai = ai;
    session.budget.start_artefact();
    session.recognised += 1;
    let limits = opts.limits;
    let mut stats = ScanStats { files_seen: 1, ..ScanStats::default() };

    let findings = if meta.is_dir() {
        let dir = cap_std::fs::Dir::open_ambient_dir(path, cap_std::ambient_authority())
            .map_err(|e| not_image(format!("cannot open the layout directory ({})", clean(e))))?;
        let src = Source::Dir(dir);
        src.read("oci-layout", MAX_JSON_BYTES).map_err(|why| not_image(format!("no oci-layout file ({why})")))?;
        let images = image_layers(&src, Format::Oci, &name, &mut session).map_err(not_image)?;
        scan_layers(&name, &src, images, 1, &mut stats, &mut session)
    } else {
        if meta.len() > limits.max_artefact_bytes {
            let why = LimitExceeded::Size { limit: limits.max_artefact_bytes, size: meta.len() }.to_string();
            return Err(ImageError::Read { path: shown, why });
        }
        let read_err = |e: io::Error| ImageError::Read { path: shown.clone(), why: clean(e) };
        let mut bytes = Vec::new();
        std::fs::File::open(path).and_then(|f| f.take(limits.max_artefact_bytes).read_to_end(&mut bytes)).map_err(read_err)?;
        let tar: Cow<[u8]> = match sniff(&bytes) {
            Some(ArtefactKind::Gzip) => Cow::Owned(inflate(&bytes, &mut session).map_err(not_image)?),
            _ => Cow::Borrowed(&bytes),
        };
        let index = index_tar(&tar, &limits).map_err(|why| not_image(format!("not a readable tar archive ({why})")))?;
        let format =
            detect(&index.members).ok_or_else(|| not_image("it holds neither oci-layout and index.json nor manifest.json".into()))?;
        if let Some(why) = index.stopped {
            session.not_analysed(&name, 1, why);
        }
        let src = Source::Tar { bytes: &tar, members: index.members };
        let images = image_layers(&src, format, &name, &mut session).map_err(not_image)?;
        scan_layers(&name, &src, images, 1, &mut stats, &mut session)
    };
    session.handled += 1;
    stats.files_scanned = 1;
    stats.by_kind.insert(KIND_IMAGE.into(), 1);
    stats.artefact_parts_not_analysed += session.not_analysed;
    let assets = std::mem::take(&mut session.ai_assets);
    Ok((ScanResult { root: path.to_path_buf(), findings, stats, warnings: session.warnings }, assets))
}

/// Inflate a gzip-compressed image tarball into memory, within the scan's
/// budget, the ratio cap and the artefact cap.
fn inflate(bytes: &[u8], session: &mut Session) -> Result<Vec<u8>, String> {
    let limits = *session.budget.limits();
    let compressed = Some(bytes.len() as u64);
    let meter = Meter::new(compressed, &session.budget);
    let mut out = Vec::new();
    let read = Metered { inner: GzDecoder::new(bytes), meter: &meter }.take(limits.max_artefact_bytes + 1).read_to_end(&mut out);
    let synced = meter.sync(&mut 0, &mut session.budget);
    if let Err(e) = read {
        return Err(meter.reason(&limits, compressed).unwrap_or_else(|| format!("not a readable gzip stream ({})", clean(e))));
    }
    synced.map_err(|e| e.to_string())?;
    if out.len() as u64 > limits.max_artefact_bytes {
        return Err(format!("it decompresses past the {}-byte artefact cap", limits.max_artefact_bytes));
    }
    Ok(out)
}

// ---------------------------------------------------------- the scan hook

/// Scan a tar or gzip file, or member (`kind` says which). `None`: not
/// handled (not a readable tar, or a gzip stream that does not hold a tar).
pub(crate) fn scan(kind: ArtefactKind, rel_path: &str, bytes: &[u8], stats: &mut ScanStats, session: &mut Session) -> Option<Scanned> {
    let depth = session.depth + 1;
    if kind == ArtefactKind::Gzip {
        match gzip_holds_tar(bytes) {
            Ok(true) => {}
            Ok(false) => return None,
            Err(why) => {
                session.not_analysed(rel_path, 1, format!("not a readable gzip stream ({why}); skipped"));
                return None;
            }
        }
        let findings = walk_members(rel_path, GzDecoder::new(bytes), Some(bytes.len() as u64), depth, stats, session)?;
        return Some(Scanned { kind: KIND_GZIP, findings });
    }
    let index = match index_tar(bytes, session.budget.limits()) {
        Ok(index) => index,
        Err(why) => {
            session.not_analysed(rel_path, 1, format!("not a readable tar archive ({why}); skipped"));
            return None;
        }
    };
    if let Some(format) = detect(&index.members) {
        let stopped = index.stopped;
        let src = Source::Tar { bytes, members: index.members };
        match image_layers(&src, format, rel_path, session) {
            Ok(images) => {
                if let Some(why) = stopped {
                    session.not_analysed(rel_path, 1, why);
                }
                let findings = scan_layers(rel_path, &src, images, depth, stats, session);
                return Some(Scanned { kind: KIND_IMAGE, findings });
            }
            Err(why) if format == Format::Oci => {
                session.warn(rel_path, format!("not a readable OCI image layout ({why}); scanned as a tar archive"));
            }
            // A `manifest.json` that is not a docker save manifest: a tar.
            Err(_) => {}
        }
    }
    let findings = walk_members(rel_path, bytes, None, depth, stats, session)?;
    Some(Scanned { kind: KIND_TAR, findings })
}

/// Whether a gzip stream's first 512 decompressed bytes are a tar header.
/// `Err`: the stream cannot be read.
fn gzip_holds_tar(bytes: &[u8]) -> Result<bool, String> {
    let mut block = Vec::with_capacity(512);
    GzDecoder::new(bytes).take(512).read_to_end(&mut block).map_err(clean)?;
    Ok(block.len() == 512 && is_tar_block(&block))
}

/// A tar header block: all zeros (an empty archive) or a valid checksum.
fn is_tar_block(b: &[u8]) -> bool {
    let Some(b) = b.get(..512) else { return false };
    if b.iter().all(|&x| x == 0) {
        return true;
    }
    let field = &b[148..156];
    let digits: Vec<u8> = field.iter().copied().skip_while(|&c| c == b' ').take_while(|c| (b'0'..=b'7').contains(c)).collect();
    let Ok(stored) = u32::from_str_radix(std::str::from_utf8(&digits).unwrap_or(""), 8) else { return false };
    let sum: u32 = b.iter().enumerate().map(|(i, &x)| if (148..156).contains(&i) { 32 } else { u32::from(x) }).sum();
    stored == sum
}

/// Walk a tar that is not an image, and scan each regular member with
/// `depth` archives around it.
fn walk_members(
    archive: &str,
    reader: impl Read,
    compressed: Option<u64>,
    depth: u32,
    stats: &mut ScanStats,
    session: &mut Session,
) -> Option<Vec<Finding>> {
    if let Err(e) = session.budget.check_depth(depth) {
        session.not_analysed(archive, 1, e);
        return Some(Vec::new());
    }
    let mut findings = Vec::new();
    let walked = walk_tar(archive, reader, compressed, session, &mut |entry, session| {
        if let Some(bytes) = entry.bytes {
            jar::scan_member(Member { label: entry.label, bytes }, depth, stats, session, &mut findings);
        }
    });
    match walked {
        Ok(()) => Some(findings),
        Err(why) => {
            session.not_analysed(archive, 1, format!("not a readable tar archive ({why}); skipped"));
            None
        }
    }
}

// ------------------------------------------------------------- the metering

/// Why a metered stream stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Trip {
    Budget,
    Ratio,
}

/// Counts the bytes a stream yields and refuses those past what the scan's
/// budget, or the stream's ratio cap, allows. Shared (through `Cell`s) by the
/// reader inside `tar::Archive` and the walk that charges the budget.
struct Meter {
    read: Cell<u64>,
    /// Stream bytes allowed: those read when the budget was last charged,
    /// plus what is left in it.
    allow: Cell<u64>,
    /// Stream bytes allowed by the ratio (a gzip stream), or `u64::MAX`.
    ratio_cap: u64,
    tripped: Cell<Option<Trip>>,
}

fn remaining(budget: &Budget) -> u64 {
    budget.limits().max_decompressed_bytes.saturating_sub(budget.decompressed())
}

impl Meter {
    /// A meter for a stream of `compressed` bytes (gzip), or `None` (a tar).
    fn new(compressed: Option<u64>, budget: &Budget) -> Meter {
        let ratio_cap = compressed.map_or(u64::MAX, |c| c.saturating_mul(budget.limits().max_ratio));
        Meter { read: Cell::new(0), allow: Cell::new(remaining(budget)), ratio_cap, tripped: Cell::new(None) }
    }

    /// Charge the budget for the bytes read since `charged`, then allow the
    /// stream what the budget has left (nested scans charge it too).
    fn sync(&self, charged: &mut u64, budget: &mut Budget) -> Result<(), LimitExceeded> {
        let read = self.read.get();
        budget.charge_bytes(read.saturating_sub(*charged))?;
        *charged = read;
        self.allow.set(read.saturating_add(remaining(budget)));
        Ok(())
    }

    /// The warning, when this meter stopped the stream.
    fn reason(&self, limits: &Limits, compressed: Option<u64>) -> Option<String> {
        Some(match self.tripped.get()? {
            Trip::Budget => LimitExceeded::DecompressedBytes { limit: limits.max_decompressed_bytes }.to_string(),
            Trip::Ratio => format!(
                "stopped: the gzip stream inflates past {}:1 of its {} compressed bytes",
                limits.max_ratio,
                compressed.unwrap_or_default()
            ),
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
        let (read, allow) = (m.read.get(), m.allow.get());
        let limit = allow.min(m.ratio_cap);
        if read >= limit {
            // At the limit, the end of the stream is fine and more data is not.
            let mut probe = [0u8; 1];
            if self.inner.read(&mut probe)? == 0 {
                return Ok(0);
            }
            m.tripped.set(Some(if m.ratio_cap <= allow { Trip::Ratio } else { Trip::Budget }));
            return Err(io::Error::other("a scan limit was reached"));
        }
        let max = usize::try_from(limit - read).map_or(buf.len(), |left| left.min(buf.len()));
        let n = self.inner.read(&mut buf[..max])?;
        m.read.set(read + n as u64);
        Ok(n)
    }
}

// ------------------------------------------------------------ the tar walker

/// What a tar entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryKind {
    File,
    Dir,
    /// A symbolic or hard link: recorded, never followed.
    Link,
    /// A device, FIFO or unknown type.
    Other,
}

/// One entry of a tar, as handed to a walk's visitor.
pub(crate) struct TarEntry {
    /// The entry's name without leading `/` and `./`, empty or `.` segments
    /// (`..` is kept): a key for whiteouts, never a file-system path.
    pub path: String,
    /// `archive!path`, for findings and warnings.
    pub label: String,
    /// A regular member's bytes, when read in full within the caps.
    pub bytes: Option<Vec<u8>>,
}

/// The entry's name as a key: see [`TarEntry::path`].
fn normalize(raw: &[u8]) -> String {
    let name = String::from_utf8_lossy(raw);
    name.split('/').filter(|p| !p.is_empty() && *p != ".").collect::<Vec<_>>().join("/")
}

/// The records of a PAX extended header that matter here.
#[derive(Debug, Default, PartialEq, Eq)]
struct Pax {
    path: Option<Vec<u8>>,
    size: bool,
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
        match &record[..eq] {
            b"path" => pax.path = Some(record[eq + 1..].to_vec()),
            b"size" => pax.size = true,
            _ => {}
        }
        data = &data[len..];
    }
    Some(pax)
}

/// What [`next_entry`] found.
enum Next<'a, R: 'a + Read> {
    /// Boxed: a `tar::Entry` is several hundred bytes.
    Entry(Box<tar::Entry<'a, R>>, Vec<u8>, EntryKind),
    End,
    /// The first header is not a tar header: nothing was read.
    NotTar(String),
    /// Stop the walk; the text is the warning.
    Stop(String),
}

/// The next entry of a raw-mode tar stream, with GNU long names and PAX
/// paths applied (each read within its cap), and every header charged
/// against the entry cap of `budget`.
fn next_entry<'a, R: 'a + Read>(entries: &mut tar::Entries<'a, R>, budget: &mut Budget, started: &mut bool) -> Next<'a, R> {
    let (mut long_name, mut pax_name): (Option<Vec<u8>>, Option<Vec<u8>>) = (None, None);
    loop {
        let mut entry = match entries.next() {
            None if long_name.is_some() || pax_name.is_some() => {
                return Next::Stop("stopped: the archive ends after a long-name or PAX header".into())
            }
            None => return Next::End,
            Some(Err(e)) if !*started => return Next::NotTar(clean(e)),
            Some(Err(e)) => return Next::Stop(format!("stopped: {}", clean(e))),
            Some(Ok(entry)) => entry,
        };
        *started = true;
        if let Err(e) = budget.charge_entry() {
            return Next::Stop(e.to_string());
        }
        let kind = entry.header().entry_type();
        let size = entry.size();
        let cap = if kind.is_pax_local_extensions() {
            Some(MAX_PAX_HEADER)
        } else if kind.is_gnu_longname() || kind.is_gnu_longlink() {
            Some(MAX_LONG_NAME)
        } else {
            None
        };
        if let Some(cap) = cap {
            if size > cap {
                return Next::Stop(format!("stopped: an extended header of {size} bytes is over the {cap}-byte cap"));
            }
            let mut data = Vec::new();
            if let Err(e) = entry.read_to_end(&mut data) {
                return Next::Stop(format!("stopped: {}", clean(e)));
            }
            if kind.is_gnu_longname() {
                while data.last() == Some(&0) {
                    data.pop();
                }
                long_name = Some(data);
            } else if kind.is_pax_local_extensions() {
                match parse_pax(&data) {
                    Some(Pax { size: true, .. }) => {
                        return Next::Stop("stopped: a PAX size record is not supported (members over 8 GiB are beyond every cap)".into())
                    }
                    Some(Pax { path, .. }) => pax_name = path.or(pax_name),
                    None => return Next::Stop("stopped: a malformed PAX header".into()),
                }
            }
            // A long link name is never needed: links are not followed.
            continue;
        }
        if kind.is_pax_global_extensions() {
            continue;
        }
        if kind.is_gnu_sparse() {
            return Next::Stop("stopped: GNU sparse members are not supported".into());
        }
        let raw = pax_name.or(long_name).unwrap_or_else(|| entry.path_bytes().into_owned());
        let kind = match kind {
            tar::EntryType::Regular | tar::EntryType::Continuous => EntryKind::File,
            tar::EntryType::Directory => EntryKind::Dir,
            tar::EntryType::Symlink | tar::EntryType::Link => EntryKind::Link,
            _ => EntryKind::Other,
        };
        return Next::Entry(Box::new(entry), raw, kind);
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
/// within the text-member cap, or within the artefact cap when its first
/// bytes are an artefact's.
fn read_member(entry: &mut impl Read, size: u64, limits: &Limits) -> io::Result<MemberData> {
    if size > limits.max_artefact_bytes {
        return Ok(MemberData::OverArtefactCap(size));
    }
    let head = usize::try_from(size).map_or(SNIFF_BYTES, |s| s.min(SNIFF_BYTES));
    let mut bytes = vec![0u8; head];
    entry.read_exact(&mut bytes)?;
    let cap = if sniff(&bytes).is_some() { limits.max_artefact_bytes } else { limits.max_text_member_bytes };
    if size > cap {
        return Ok(MemberData::OverTextCap);
    }
    entry.read_to_end(&mut bytes)?;
    Ok(MemberData::Read(bytes))
}

/// Walk the tar stream `reader`, labelled `archive`, and hand every entry
/// (regular members with their bytes) to `visit`. `compressed` is the size
/// of a gzip stream `reader` inflates, for the ratio cap. Reaching a cap or a
/// corrupt header is a warning. `Err`: the first header is not a tar header
/// (nothing was visited).
pub(crate) fn walk_tar(
    archive: &str,
    reader: impl Read,
    compressed: Option<u64>,
    session: &mut Session,
    visit: &mut dyn FnMut(TarEntry, &mut Session),
) -> Result<(), String> {
    let limits = *session.budget.limits();
    let meter = Meter::new(compressed, &session.budget);
    let mut charged = 0u64;
    let mut tar = tar::Archive::new(Metered { inner: reader, meter: &meter });
    let mut entries = tar.entries().map_err(clean)?.raw(true);
    let mut warnings = Warnings::default();
    let (mut started, mut over_text_cap) = (false, 0u64);
    let stopped = loop {
        let (mut entry, raw, kind) = match next_entry(&mut entries, &mut session.budget, &mut started) {
            Next::Entry(entry, raw, kind) => (entry, raw, kind),
            Next::End => break None,
            Next::NotTar(why) => match meter.reason(&limits, compressed) {
                Some(reason) => break Some(reason),
                None => return Err(why),
            },
            Next::Stop(why) => break Some(meter.reason(&limits, compressed).unwrap_or(why)),
        };
        let path = normalize(&raw);
        let label = archive::member_label(archive, path.as_bytes());
        let mut bytes = None;
        if kind == EntryKind::File && !path.is_empty() {
            let size = entry.size();
            match read_member(&mut entry, size, &limits) {
                Ok(MemberData::Read(b)) => bytes = Some(b),
                Ok(MemberData::OverTextCap) => over_text_cap += 1,
                Ok(MemberData::OverArtefactCap(size)) => {
                    warnings.skip(session, &label, 1, LimitExceeded::Size { limit: limits.max_artefact_bytes, size })
                }
                Err(e) => break Some(meter.reason(&limits, compressed).unwrap_or_else(|| format!("stopped: {}", clean(e)))),
            }
        }
        drop(entry);
        if let Err(e) = meter.sync(&mut charged, &mut session.budget) {
            break Some(e.to_string());
        }
        visit(TarEntry { path, label, bytes }, session);
        if let Err(e) = meter.sync(&mut charged, &mut session.budget) {
            break Some(e.to_string());
        }
    };
    // Charge what was read after the last entry (padding, the end blocks).
    let _ = meter.sync(&mut charged, &mut session.budget);
    if let Some(why) = stopped {
        warnings.skip(session, archive, 1, why);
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
    warnings.finish(session, archive);
    Ok(())
}

/// The regular members of an in-memory tar, by name, without reading their
/// data (for an image tarball's blobs). Names over [`MAX_INDEXED_NAME`]
/// bytes are left out; entries are capped as in a walk (on a budget of its
/// own, so a later walk is not charged twice).
struct TarIndex {
    members: BTreeMap<String, Range<usize>>,
    /// Why the index stopped before the end, if it did.
    stopped: Option<String>,
}

fn index_tar(bytes: &[u8], limits: &Limits) -> Result<TarIndex, String> {
    let mut budget = Budget::new(*limits);
    let mut tar = tar::Archive::new(bytes);
    let mut entries = tar.entries().map_err(clean)?.raw(true);
    let mut members = BTreeMap::new();
    let mut started = false;
    let stopped = loop {
        match next_entry(&mut entries, &mut budget, &mut started) {
            Next::Entry(entry, raw, EntryKind::File) => {
                let path = normalize(&raw);
                if path.is_empty() || path.len() > MAX_INDEXED_NAME {
                    continue;
                }
                let (Ok(start), Ok(len)) = (usize::try_from(entry.raw_file_position()), usize::try_from(entry.size())) else {
                    continue;
                };
                if let Some(end) = start.checked_add(len).filter(|&end| end <= bytes.len()) {
                    members.insert(path, start..end);
                }
            }
            Next::Entry(..) => {}
            Next::End => break None,
            Next::NotTar(why) => return Err(why),
            Next::Stop(why) => break Some(why),
        }
    };
    Ok(TarIndex { members, stopped })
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
        members: BTreeMap<String, Range<usize>>,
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
            Source::Tar { bytes, members } => {
                let bytes: &'a [u8] = bytes;
                let range = members.get(path).ok_or_else(|| format!("{path} is not in the image"))?;
                let len = range.len() as u64;
                if len > cap {
                    return Err(format!("{path}: {}", LimitExceeded::Size { limit: cap, size: len }));
                }
                Ok(Cow::Borrowed(&bytes[range.clone()]))
            }
            Source::Dir(root) => read_layout_file(root, path, cap).map(Cow::Owned),
        }
    }

    fn contains(&self, path: &str) -> bool {
        match self {
            Source::Tar { members, .. } => members.contains_key(path),
            Source::Dir(_) => true,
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

/// An OCI index or manifest: only the descriptors' digests are kept.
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

fn parse_json<T: for<'de> Deserialize<'de>>(bytes: &[u8], what: &str) -> Result<T, String> {
    serde_json::from_slice(bytes).map_err(|e| format!("{what} is not a readable image manifest ({})", clean(e)))
}

/// The layers of each image in `src`, bottom layer first. `Err`: not an
/// image (its `index.json` or `manifest.json` cannot be read or names no
/// layer the source holds).
fn image_layers(src: &Source, format: Format, image: &str, session: &mut Session) -> Result<Vec<Vec<LayerRef>>, String> {
    let mut warnings = Warnings::default();
    let images = match format {
        Format::Oci => oci_layers(src, image, session, &mut warnings),
        Format::Docker => docker_layers(src, image, session, &mut warnings),
    };
    warnings.finish(session, image);
    images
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
        for d in children {
            if queue.len() >= MAX_MANIFESTS {
                warnings.skip(session, image, 1, format!("skipped manifests past the first {MAX_MANIFESTS}"));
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
        let mismatch = digest_mismatch(&descriptor.digest, &bytes);
        if let Some(why) = &mismatch {
            warnings.warn(session, &label, format!("{why}; manifest followed, the layers it names labelled unverified"));
        }
        let unverified = parent_unverified || mismatch.is_some();
        let doc: OciDoc = match parse_json(&bytes, "the manifest") {
            Ok(doc) => doc,
            Err(why) => {
                warnings.skip(session, &label, 1, format!("skipped a manifest: {why}"));
                continue;
            }
        };
        if let Some(children) = doc.manifests {
            if depth >= MAX_INDEX_DEPTH {
                warnings.skip(session, &label, 1, format!("skipped an index nested more than {MAX_INDEX_DEPTH} deep"));
            } else {
                enqueue(&mut queue, children, depth + 1, unverified, warnings, session);
            }
            continue;
        }
        let mut layers = Vec::new();
        for d in doc.layers.unwrap_or_default() {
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
            // locations this path is written to.
            if path.is_empty() || path.len() > MAX_INDEXED_NAME || path.split('/').any(|p| p == "..") || path.contains(char::is_control) {
                warnings.skip(session, image, 1, "skipped a layer whose path is not a plain relative name");
                continue;
            }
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

/// Findings of lower layers by path, so that a later layer's whiteouts and
/// replacements can note that a file is not in the final file system. A
/// finding is noted at most once and then dropped from the map, and a
/// layer's own findings join the map only when it is done, so each lookup
/// touches only findings it notes.
#[derive(Default)]
struct Visibility {
    lower: BTreeMap<String, Vec<(usize, Range<usize>)>>,
    current: Vec<(String, usize, Range<usize>)>,
}

impl Visibility {
    fn record(&mut self, path: String, layer: usize, findings: Range<usize>) {
        self.current.push((path, layer, findings));
    }

    fn finish_layer(&mut self) {
        for (path, layer, range) in self.current.drain(..) {
            self.lower.entry(path).or_default().push((layer, range));
        }
    }

    /// Paths with lower-layer findings at `path` (when `exact`) and under it.
    fn take(&mut self, path: &str, exact: bool) -> Vec<(usize, Range<usize>)> {
        let mut keys = Vec::new();
        if exact && self.lower.contains_key(path) {
            keys.push(path.to_string());
        }
        let prefix = if path.is_empty() { String::new() } else { format!("{path}/") };
        if !exact || !path.is_empty() {
            let under = self.lower.range::<str, _>((Bound::Included(prefix.as_str()), Bound::Unbounded));
            keys.extend(under.take_while(|(k, _)| k.starts_with(&prefix)).map(|(k, _)| k.clone()));
        }
        keys.iter().filter_map(|k| self.lower.remove(k)).flatten().collect()
    }

    /// Apply an entry at `path` of layer `layer` to the lower layers.
    fn apply(&mut self, path: &str, layer: usize, layers: &[LayerRef], findings: &mut [Finding]) {
        let by = &layers[layer].label;
        let (hidden, how) = match whiteout(path) {
            Some(Whiteout::Delete(target)) => (self.take(&target, true), format!("deleted by a whiteout in layer {by}")),
            Some(Whiteout::Opaque(dir)) => (self.take(dir, false), format!("its directory is made opaque in layer {by}")),
            None if path.is_empty() => return,
            None => (self.lower.remove(path).unwrap_or_default(), format!("replaced in layer {by}")),
        };
        for (lower, range) in hidden {
            let note = format!("not in the image's final file system ({how}), but still shipped in layer {}", layers[lower].label);
            for f in &mut findings[range] {
                f.notes.push(note.clone());
            }
        }
    }
}

/// Scan the layers of each image, bottom first, with members at `depth`. A
/// layer shared by several images is scanned once.
fn scan_layers(
    image: &str,
    src: &Source,
    images: Vec<Vec<LayerRef>>,
    depth: u32,
    stats: &mut ScanStats,
    session: &mut Session,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    if let Err(e) = session.budget.check_depth(depth) {
        session.not_analysed(image, 1, e);
        return findings;
    }
    let mut scanned = BTreeSet::new();
    let mut warnings = Warnings::default();
    let max = session.budget.limits().max_artefact_bytes;
    for mut layers in images {
        let mut vis = Visibility::default();
        for j in 0..layers.len() {
            if !scanned.insert(layers[j].label.clone()) {
                continue;
            }
            let label = format!("{image}!{}", layers[j].label);
            let blob = match src.read(&layers[j].path, max) {
                Ok(blob) => blob,
                Err(why) => {
                    warnings.skip(session, &label, 1, format!("skipped a layer: {why}"));
                    continue;
                }
            };
            // The digest is checked against the bytes; a layer that does not
            // match is still scanned, under an `unverified:` label (AQ-09).
            if let Some((relabel, why)) = check_digest(&layers[j].label, &blob) {
                warnings.skip(session, &label, 1, why);
                layers[j].label = relabel;
            } else if layers[j].listed_unverified {
                layers[j].label = format!("unverified:{}", layers[j].label);
            }
            let label = format!("{image}!{}", layers[j].label);
            let layers = &layers;
            let walked = walk_layer(&label, &blob, session, &mut |entry, session| {
                let TarEntry { path, label, bytes } = entry;
                vis.apply(&path, j, layers, &mut findings);
                let Some(bytes) = bytes.filter(|_| whiteout(&path).is_none()) else { return };
                let start = findings.len();
                jar::scan_member(Member { label, bytes }, depth, stats, session, &mut findings);
                if findings.len() > start {
                    vis.record(path, j, start..findings.len());
                }
            });
            vis.finish_layer();
            if let Err(why) = walked {
                warnings.skip(session, &label, 1, format!("skipped a layer: {why}"));
            }
        }
    }
    warnings.finish(session, image);
    findings
}

/// Check a layer label that is a digest against the layer's bytes:
/// `None` when it matches, or when the label is a path (a legacy docker
/// save layer) and claims no digest; otherwise the label to use instead,
/// `unverified:<digest>`, and the warning to give (AQ-09).
fn check_digest(label: &str, blob: &[u8]) -> Option<(String, String)> {
    let why = digest_mismatch(label, blob)?;
    Some((format!("unverified:{label}"), format!("{why}; layer labelled unverified")))
}

/// Why `bytes` cannot be taken as the blob `digest` names (`the blob does
/// not match its digest`, or an algorithm that is not checked), or `None`
/// when they match or `digest` is not `algorithm:encoded` at all.
fn digest_mismatch(digest: &str, bytes: &[u8]) -> Option<String> {
    let (alg, encoded) = digest.split_once(':').filter(|_| blob_path(digest).is_some())?;
    match super::digest::hex(alg, bytes) {
        None => Some(format!("digest algorithm '{alg}' is not checked")),
        Some(hex) => (hex != encoded).then(|| "the blob does not match its digest".to_string()),
    }
}

/// Walk one layer blob: a gzip-compressed or plain tar. An empty layer (no
/// bytes, or only zeros) has nothing in it.
fn walk_layer(label: &str, blob: &[u8], session: &mut Session, visit: &mut dyn FnMut(TarEntry, &mut Session)) -> Result<(), String> {
    if blob.starts_with(&[0x1f, 0x8b]) {
        return walk_tar(label, GzDecoder::new(blob), Some(blob.len() as u64), session, visit)
            .map_err(|why| format!("not a gzip-compressed tar ({why})"));
    }
    if blob.starts_with(&ZSTD_MAGIC) {
        return Err("zstd-compressed layers are not supported".into());
    }
    if blob.iter().all(|&b| b == 0) {
        return Ok(());
    }
    walk_tar(label, blob, None, session, visit).map_err(|why| format!("not a tar ({why})"))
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

        assert_eq!(parse_pax(b"12 path=abc\n"), Some(Pax { path: Some(b"abc".to_vec()), size: false }));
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
        assert_eq!((found.kind, found.findings.len()), ("image", 0));
        assert_eq!(s.warnings, ["img.tar: skipped a manifest whose digest is not algorithm:encoded"]);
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
    /// held or not, and counts as not analysed.
    #[test]
    fn a_layer_path_with_a_control_character_is_refused_and_never_repeated() {
        for bad in ["a\u{c}b/layer.tar", "\u{1b}[2J.tar", "a\nb.tar", "a\u{85}b.tar"] {
            let layer = tar_of(&[("k.pem", E::File(KEY))]);
            let manifest = json(serde_json::json!([{"Layers": [bad, "ok.tar", "gone.tar"]}]));
            let tar = tar_of(&[("manifest.json", E::File(&manifest)), ("ok.tar", E::File(&layer)), (bad, E::File(&layer))]);
            let mut s = session(Limits::default());
            let found = scan_bytes("d.tar", &tar, &mut s).unwrap();
            assert_eq!(paths(&found), ["d.tar!ok.tar!k.pem"], "{bad:?}");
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
        assert_eq!(found.kind, "image");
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
        assert_eq!(s.warnings.len(), 1, "{:?}", s.warnings);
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
}
