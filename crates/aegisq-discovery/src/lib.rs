//! AegisQ Discovery: a read-only cryptographic inventory scanner.
//!
//! [`scan`] walks a directory tree and dispatches each file to the relevant
//! detectors:
//!
//! | Detector | Files | Finds |
//! |---|---|---|
//! | [`source`] | source code in 10 languages | cryptographic API call sites |
//! | [`protocols`] | `sshd_config`, nginx, httpd, `openssl.cnf` | TLS/SSH key exchange, ciphers, versions |
//! | [`material`] | PEM/DER files, `authorized_keys`, `*.pub` | certificates, public keys, private-key headers |
//! | [`deps`] | Cargo, npm, PyPI, Go, Maven/Gradle manifests | cryptographic libraries |
//!
//! [`binary`] recognises artefacts by magic bytes before the binary-file skip
//! and reads them in memory, bounded by [`binary::Limits`]: JAR, WAR and EAR
//! archives (class-file constants, key stores by magic, and members through
//! the rules above), ELF/PE executables (linked crypto libraries and
//! imports, PEM headers in read-only data), and tar archives and container
//! images (OCI layouts and `docker save` tarballs, layer by layer, with
//! whiteouts applied; [`binary::oci::scan_image`] for `scan --image`).
//! [`kms`] reads key specs (never key material) from Terraform `.tf`
//! files, and from Terraform state only with
//! [`ScanOptions::include_tfstate`], and from AWS, Google Cloud and Azure
//! CLI JSON exports: `.json` files recognised by shape, and files named in
//! [`ScanOptions::kms_exports`] (`--kms-export`).
//!
//! The scanner never writes, never executes project code, never makes network
//! connections, and never decodes private key material.
//!
//! Findings covered by an `aegisq:ignore` comment are marked as suppressed
//! (see [`suppress`]), not removed.

#![forbid(unsafe_code)]

pub mod ai;
pub mod ast;
pub mod binary;
pub mod deps;
mod fsread;
#[doc(hidden)]
pub mod fuzz;
pub mod kms;
pub mod material;
pub mod protocols;
pub mod source;
pub mod suppress;

use aegisq_core::Finding;
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use time::OffsetDateTime;

/// Directories that are skipped by default: VCS metadata, dependency caches
/// and build output.
pub const DEFAULT_EXCLUDED_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "target",
    "vendor",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    ".mypy_cache",
    ".gradle",
    ".idea",
    ".next",
];

#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Files larger than this are skipped.
    pub max_file_bytes: u64,
    /// Extra glob patterns (relative to the root) to exclude.
    pub exclude: Vec<String>,
    /// Also descend into [`DEFAULT_EXCLUDED_DIRS`].
    pub include_default_excluded: bool,
    /// Reference time for certificate validity calculations.
    pub now: OffsetDateTime,
    /// Honour `aegisq:ignore` comments. Turn off to audit what was suppressed.
    pub honor_suppressions: bool,
    /// Parse source with tree-sitter (see [`ast`] for the grammars). Turn off to
    /// use line rules only and run no C parser on scanned files.
    pub syntax_analysis: bool,
    /// Caps on archives, image layers and executables ([`binary::Limits`]).
    pub limits: binary::Limits,
    /// Read Terraform state (`*.tfstate`, `*.tfstate.backup`) for key specs,
    /// through the same attribute allow-list as `.tf` files
    /// ([`kms::terraform`]). Off by default: state can hold secrets and
    /// private keys in plain text, so state files are skipped with a warning.
    pub include_tfstate: bool,
    /// Files to read as cloud CLI KMS exports whatever their name or
    /// encoding ([`kms::cli_json::scan_export`]), only through its field
    /// allow-list and by no other rule. A file inside the scanned tree is
    /// read once, at its place in the walk; the others after the walk, under
    /// the path as given.
    pub kms_exports: Vec<PathBuf>,
    /// With the AI rules ([`scan_with_ai`]): the exact host names of the
    /// organisation's AI gateway. An SDK client whose base URL resolves to
    /// one of them gets `route = gateway` ([`ai::callsite::apply_gateway_hosts`]);
    /// nothing else ever does. Exact names only: an entry is never read as a
    /// pattern. Empty by default.
    pub ai_gateway_hosts: Vec<String>,
    /// With the AI rules ([`scan_with_ai`]): also read the per-user MCP
    /// client configurations under this home directory, at the fixed
    /// locations of [`ai::user_configs::USER_CONFIGS`] for this system and
    /// nowhere else (`scan --ai --ai-user-configs`). They are reported
    /// under `~/`, never the absolute path. `None` (the default): nothing
    /// outside the scanned tree is read.
    pub ai_user_home: Option<PathBuf>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        ScanOptions {
            max_file_bytes: 2 * 1024 * 1024,
            exclude: vec![],
            include_default_excluded: false,
            now: OffsetDateTime::now_utc(),
            honor_suppressions: true,
            syntax_analysis: true,
            limits: binary::Limits::default(),
            include_tfstate: false,
            kms_exports: Vec::new(),
            ai_gateway_hosts: Vec::new(),
            ai_user_home: None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ScanStats {
    pub files_seen: usize,
    pub files_scanned: usize,
    pub skipped_too_large: usize,
    pub skipped_binary: usize,
    pub skipped_excluded: usize,
    /// Findings marked as suppressed by `aegisq:ignore`.
    pub suppressed: usize,
    /// Files analysed with syntax-aware rules.
    pub syntax_analysed: usize,
    /// Files where syntax analysis failed or timed out (line rules only).
    pub syntax_fallbacks: usize,
    /// Files scanned per detector kind (`python`, `config.tls`, `manifest`...).
    pub by_kind: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanResult {
    pub root: PathBuf,
    pub findings: Vec<Finding>,
    pub stats: ScanStats,
    pub warnings: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("scan root {0} does not exist")]
    NoSuchRoot(String),
    #[error("invalid exclude pattern: {0}")]
    BadPattern(String),
    #[error("KMS export {0} is not a readable file")]
    NoSuchKmsExport(String),
}

fn relative(root: &Path, p: &Path) -> String {
    let rel = p.strip_prefix(root).unwrap_or(p);
    let s = rel.to_string_lossy().replace('\\', "/");
    if s.is_empty() {
        p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
    } else {
        s
    }
}

fn is_binary(bytes: &[u8]) -> bool {
    bytes.iter().take(8192).any(|b| *b == 0)
}

/// Scan a single file's bytes with line rules only. `rel_path` is used for
/// reporting only.
pub fn scan_bytes(rel_path: &str, bytes: &[u8], now: OffsetDateTime, stats: &mut ScanStats) -> Vec<Finding> {
    scan_bytes_with(rel_path, bytes, now, false, stats)
}

/// Scan a single file's bytes, optionally with syntax-aware source analysis.
/// Artefact warnings are dropped; [`scan_bytes_in`] keeps them.
pub fn scan_bytes_with(rel_path: &str, bytes: &[u8], now: OffsetDateTime, syntax: bool, stats: &mut ScanStats) -> Vec<Finding> {
    scan_bytes_in(rel_path, bytes, stats, &mut binary::Session::new(now, syntax, binary::Limits::default()))
}

/// Scan a single file's bytes, or an archive member's, within a scan's
/// [`binary::Session`] (its time, syntax setting, limits, depth and
/// warnings). `rel_path` is used for reporting only.
pub fn scan_bytes_in(rel_path: &str, bytes: &[u8], stats: &mut ScanStats, session: &mut binary::Session) -> Vec<Finding> {
    let (now, syntax) = (session.now, session.syntax);
    // A member's label is `archive!path/in/archive`: a member at the
    // archive's root is named by what follows the last `!`.
    let file_name = match session.depth {
        0 => rel_path.rsplit('/').next(),
        _ => rel_path.rsplit(['/', '!']).next(),
    }
    .unwrap_or(rel_path);
    let ext = Path::new(file_name).extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase);
    let mut kinds: Vec<&'static str> = Vec::new();
    let mut out = Vec::new();

    // Terraform state can hold secrets and private keys in plain text: no
    // rule reads it, and only the KMS allow-list does with --include-tfstate.
    if kms::terraform::is_state_file(file_name) {
        if !session.include_tfstate {
            stats.skipped_excluded += 1;
            session.warn(
                rel_path,
                "Terraform state skipped: it can hold secrets and private keys in plain text \
                 (--include-tfstate reads key specs from it through an allow-list)",
            );
            return out;
        }
        if let Some(found) = kms::terraform::scan_state(rel_path, &String::from_utf8_lossy(bytes), session) {
            stats.files_scanned += 1;
            *stats.by_kind.entry(found.kind.into()).or_default() += 1;
            out = found.findings;
        }
        return out;
    }

    let looks_pem = bytes.starts_with(b"-----") || bytes.windows(11).take(4096).any(|w| w == b"-----BEGIN ");
    if matches!(ext.as_deref(), Some("der" | "cer" | "crt" | "cert")) && !looks_pem {
        let f = material::scan_der(rel_path, bytes, now);
        if !f.is_empty() {
            stats.files_scanned += 1;
            *stats.by_kind.entry("certificate".into()).or_default() += 1;
        }
        return f;
    }
    // Archives, executables and image layers, before the binary-file skip.
    if let Some(found) = binary::dispatch(rel_path, bytes, stats, session) {
        stats.files_scanned += 1;
        *stats.by_kind.entry(found.kind.into()).or_default() += 1;
        return found.findings;
    }
    if is_binary(bytes) {
        stats.skipped_binary += 1;
        return out;
    }
    let text = String::from_utf8_lossy(bytes);

    if let Some(f) = deps::scan_manifest(file_name, rel_path, &text) {
        kinds.push("manifest");
        out.extend(f);
    }
    if let Some(found) = kms::scan(file_name, ext.as_deref(), rel_path, &text, session) {
        kinds.push(found.kind);
        out.extend(found.findings);
    }
    let lang = ext.as_deref().and_then(source::Lang::from_extension);
    let mut analysis = None;
    if let Some(lang) = lang {
        kinds.push(lang.label());
        let grammar = ext.as_deref().and_then(ast::Grammar::for_extension).filter(|g| g.is_enabled());
        analysis = match grammar.filter(|_| syntax && cfg!(feature = "ast")) {
            Some(g) => {
                let a = analyze_guarded(|| ast::analyze(g, &text));
                match a {
                    Some(_) => {
                        stats.syntax_analysed += 1;
                        kinds.push(g.label());
                    }
                    None => stats.syntax_fallbacks += 1,
                }
                a
            }
            None => None,
        };
        out.extend(source::scan_source_with(lang, rel_path, &text, analysis.as_ref()));
    }
    if session.ai {
        let mut w = Vec::new();
        let found = ai::scan_text(file_name, rel_path, &text, lang, analysis.as_ref(), &mut w);
        session.ai_assets.extend(found);
        session.warnings.append(&mut w);
    }
    match protocols::dialect_for(file_name, ext.as_deref()) {
        Some(protocols::Dialect::Ssh) => {
            kinds.push("config.ssh");
            out.extend(protocols::scan_ssh(rel_path, &text));
        }
        Some(protocols::Dialect::Tls) => {
            kinds.push("config.tls");
            out.extend(protocols::scan_tls(rel_path, &text));
        }
        None => {}
    }
    if text.contains("-----BEGIN ") {
        kinds.push("pem");
        out.extend(material::scan_pem_text(rel_path, &text, now));
    }
    let lname = file_name.to_ascii_lowercase();
    if lname.ends_with(".pub") || lname.starts_with("authorized_keys") || lname.starts_with("known_hosts") {
        kinds.push("ssh-keys");
        out.extend(material::scan_ssh_public_keys(rel_path, &text));
    }

    if !kinds.is_empty() {
        stats.files_scanned += 1;
        for k in kinds {
            *stats.by_kind.entry(k.into()).or_default() += 1;
        }
    }
    out
}

fn build_excludes(patterns: &[String]) -> Result<GlobSet, ScanError> {
    let mut b = GlobSetBuilder::new();
    for p in patterns {
        b.add(Glob::new(p).map_err(|e| ScanError::BadPattern(format!("{p}: {e}")))?);
    }
    b.build().map_err(|e| ScanError::BadPattern(e.to_string()))
}

/// Scan a file or directory tree.
pub fn scan(root: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
    scan_inner(root, opts, false).map(|(result, _)| result)
}

/// [`scan`], with the AI rules ([`ai`], `aegisq scan --ai`) as well: the
/// crypto result is the same as [`scan`]'s, and the AI assets come
/// separately, in canonical order with their fingerprints. An inline
/// `aegisq:ignore` suppresses an AI asset of a file on disk, or of a text
/// member of an archive or image layer, as it does a finding (never a
/// credential). With [`ScanOptions::ai_user_home`], the per-user MCP
/// configurations are read as well ([`ai::user_configs`]); no
/// `aegisq:ignore` applies to them.
pub fn scan_with_ai(root: &Path, opts: &ScanOptions) -> Result<(ScanResult, Vec<aegisq_core::AiAsset>), ScanError> {
    let (mut result, mut assets) = scan_inner(root, opts, true)?;
    if let Some(home) = &opts.ai_user_home {
        assets.extend(ai::user_configs::scan(home, ai::user_configs::Os::current(), Some(root), &mut result.warnings));
    }
    ai::callsite::apply_gateway_hosts(&mut assets, &opts.ai_gateway_hosts);
    aegisq_core::ai::assign_fingerprints(&mut assets);
    Ok((result, assets))
}

fn scan_inner(root: &Path, opts: &ScanOptions, ai: bool) -> Result<(ScanResult, Vec<aegisq_core::AiAsset>), ScanError> {
    if !root.exists() {
        return Err(ScanError::NoSuchRoot(root.display().to_string()));
    }
    let excludes = build_excludes(&opts.exclude)?;
    let mut exports = resolve_kms_exports(&opts.kms_exports)?;
    let mut stats = ScanStats::default();
    let mut findings = Vec::new();
    let mut warnings = Vec::new();
    let mut session = binary::Session::new(opts.now, opts.syntax_analysis, opts.limits);
    session.honor_suppressions = opts.honor_suppressions;
    session.include_tfstate = opts.include_tfstate;
    session.ai = ai;
    let mut ai_assets = Vec::new();
    // For a single file, report paths relative to its directory.
    let base = if root.is_file() { root.parent().unwrap_or(root).to_path_buf() } else { root.to_path_buf() };

    let walker = walkdir::WalkDir::new(root).follow_links(false).sort_by_file_name().into_iter().filter_entry(|e| {
        if e.depth() == 0 || !e.file_type().is_dir() {
            return true;
        }
        let name = e.file_name().to_string_lossy();
        opts.include_default_excluded || !DEFAULT_EXCLUDED_DIRS.contains(&name.as_ref())
    });

    for entry in walker {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                warnings.push(format!("walk error: {e}"));
                continue;
            }
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = relative(&base, entry.path());
        // A named KMS export is read through its allow-list only, even
        // when an exclude pattern matches it. A named file that turns out
        // not to be an export gets the ordinary rules below, so naming a
        // file never hides what the scan would otherwise report in it.
        stats.files_seen += 1;
        if take_kms_export(&mut exports, entry.path()) {
            let read = read_kms_export(entry.path(), &rel, opts, &mut stats, &mut session);
            warnings.append(&mut session.warnings);
            if let Some(found) = read {
                findings.extend(found);
                continue;
            }
        }
        if excludes.is_match(&rel) {
            stats.skipped_excluded += 1;
            continue;
        }
        // Type and size come from the open handle, and the read goes through
        // it, so a file swapped after the walk listed it (for a link, a FIFO
        // or something larger) is not read past the cap (AQ-08). The scan
        // root itself may be a link the user named.
        let (file, meta) = match fsread::open_regular(entry.path(), entry.depth() == 0) {
            Ok(x) => x,
            Err(e) => {
                warnings.push(format!("{rel}: {e}"));
                continue;
            }
        };
        let mut bytes = Vec::new();
        let cap = if meta.len() <= opts.max_file_bytes {
            opts.max_file_bytes
        } else if reads_large_artefact(&file, meta.len(), &session.budget, &mut bytes) {
            session.budget.limits().max_artefact_bytes
        } else {
            stats.skipped_too_large += 1;
            continue;
        };
        let read = fsread::read_rest(&file, cap, &mut bytes);
        drop(file);
        match read {
            Ok(false) => {
                stats.skipped_too_large += 1;
                warnings.push(format!("{rel}: grew past {cap} bytes while it was read; not scanned"));
            }
            Err(e) => warnings.push(format!("{rel}: {e}")),
            Ok(true) => {
                let fallbacks = stats.syntax_fallbacks;
                let handled = session.handled;
                let mut found = scan_bytes_in(&rel, &bytes, &mut stats, &mut session);
                if stats.syntax_fallbacks > fallbacks {
                    warnings.push(format!("{rel}: syntax analysis failed or exceeded its time budget; line rules only"));
                }
                warnings.append(&mut session.warnings);
                // An artefact's own bytes carry no `aegisq:ignore` comments:
                // its module applies them to each text member it scans.
                if opts.honor_suppressions && !found.is_empty() && session.handled == handled {
                    stats.suppressed += suppress::apply(&String::from_utf8_lossy(&bytes), &mut found);
                }
                findings.extend(found);
                let mut assets = std::mem::take(&mut session.ai_assets);
                if opts.honor_suppressions && !assets.is_empty() && session.handled == handled {
                    suppress::apply_ai(&String::from_utf8_lossy(&bytes), &mut assets);
                }
                ai_assets.append(&mut assets);
            }
        }
    }
    read_kms_exports(exports.iter().filter(|x| !x.done), opts, &mut stats, &mut session, &mut findings, &mut warnings);

    Ok((ScanResult { root: root.to_path_buf(), findings, stats, warnings }, ai_assets))
}

/// Read only the files of [`ScanOptions::kms_exports`], as KMS CLI exports,
/// each reported under the path as given: `aegisq scan --kms-export` without
/// a scan root. `root` of the result is the first export.
pub fn scan_kms_exports(opts: &ScanOptions) -> Result<ScanResult, ScanError> {
    let exports = resolve_kms_exports(&opts.kms_exports)?;
    let root = opts.kms_exports.first().cloned().unwrap_or_default();
    let mut stats = ScanStats::default();
    let mut findings = Vec::new();
    let mut warnings = Vec::new();
    let mut session = binary::Session::new(opts.now, opts.syntax_analysis, opts.limits);
    read_kms_exports(exports.iter(), opts, &mut stats, &mut session, &mut findings, &mut warnings);
    Ok(ScanResult { root, findings, stats, warnings })
}

/// A file named with `--kms-export`.
struct KmsExport {
    canonical: PathBuf,
    /// The path as given, with `/` separators, for files outside the tree.
    display: String,
    /// Read during the walk.
    done: bool,
}

/// Each export once, by canonical path. A missing file, or one that is not
/// a regular file, is an error before anything is read.
fn resolve_kms_exports(paths: &[PathBuf]) -> Result<Vec<KmsExport>, ScanError> {
    let mut out: Vec<KmsExport> = Vec::new();
    for p in paths {
        let display = p.to_string_lossy().replace('\\', "/");
        let canonical = std::fs::canonicalize(p).ok().filter(|c| c.is_file()).ok_or_else(|| ScanError::NoSuchKmsExport(display.clone()))?;
        if !out.iter().any(|x| x.canonical == canonical) {
            out.push(KmsExport { canonical, display, done: false });
        }
    }
    Ok(out)
}

/// Mark and return whether `path`, met in the walk, is a named export.
fn take_kms_export(exports: &mut [KmsExport], path: &Path) -> bool {
    if exports.iter().all(|x| x.done) {
        return false;
    }
    let Ok(canonical) = std::fs::canonicalize(path) else { return false };
    match exports.iter_mut().find(|x| !x.done && x.canonical == canonical) {
        Some(x) => {
            x.done = true;
            true
        }
        None => false,
    }
}

fn read_kms_exports<'a>(
    exports: impl Iterator<Item = &'a KmsExport>,
    opts: &ScanOptions,
    stats: &mut ScanStats,
    session: &mut binary::Session,
    findings: &mut Vec<Finding>,
    warnings: &mut Vec<String>,
) {
    for x in exports {
        stats.files_seen += 1;
        findings.extend(read_kms_export(&x.canonical, &x.display, opts, stats, session).unwrap_or_default());
        warnings.append(&mut session.warnings);
    }
}

/// Read one named export, within the text size cap, through
/// [`kms::cli_json::scan_export`] only. `None`: the file was read but is not
/// an export, so the caller may give it the ordinary rules instead.
fn read_kms_export(
    path: &Path,
    rel: &str,
    opts: &ScanOptions,
    stats: &mut ScanStats,
    session: &mut binary::Session,
) -> Option<Vec<Finding>> {
    // Named by the user, so a link is followed; a FIFO is still refused.
    let bytes = match fsread::read_regular(path, true, opts.max_file_bytes) {
        Ok(b) => b,
        Err(e) => {
            session.warn(rel, e);
            return Some(Vec::new());
        }
    };
    let Some(bytes) = bytes else {
        stats.skipped_too_large += 1;
        session.warn(rel, format_args!("KMS export larger than {} bytes; not read", opts.max_file_bytes));
        return Some(Vec::new());
    };
    match kms::cli_json::scan_export(rel, &bytes, session) {
        Some(found) => {
            stats.files_scanned += 1;
            *stats.by_kind.entry(found.kind.into()).or_default() += 1;
            Some(found.findings)
        }
        None => None,
    }
}

/// Whether a file over the text size cap is still read: an artefact whose
/// module reads large files ([`binary::ArtefactKind::reads_large_files`]),
/// within [`binary::Limits::max_artefact_bytes`]. Only its first bytes are
/// read to tell, into `head`, where the rest of the read continues.
fn reads_large_artefact(file: &std::fs::File, len: u64, budget: &binary::Budget, head: &mut Vec<u8>) -> bool {
    use std::io::Read;
    if !binary::ArtefactKind::any_reads_large_files() || budget.check_artefact(len).is_err() {
        return false;
    }
    match file.take(binary::SNIFF_BYTES as u64).read_to_end(head) {
        Ok(_) => binary::sniff(head).is_some_and(binary::ArtefactKind::reads_large_files),
        Err(_) => false,
    }
}

/// Run syntax analysis so that a panic in AegisQ's own analysis code (a bug)
/// falls back to line rules for that file instead of ending the scan. It
/// cannot catch an abort inside tree-sitter's C code: the 2 MiB size cap and
/// the 750 ms budget are the mitigation there (THREAT_MODEL T5b).
fn analyze_guarded(f: impl FnOnce() -> Option<ast::Analysis>) -> Option<ast::Analysis> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_panic_in_syntax_analysis_falls_back_to_line_rules() {
        assert!(analyze_guarded(|| panic!("a bug in AegisQ's analysis")).is_none());
        assert!(analyze_guarded(|| None).is_none());
    }

    #[test]
    fn scans_a_tree_and_skips_excluded_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("node_modules/x")).unwrap();
        std::fs::write(root.join("src/a.py"), "import hashlib\nh = hashlib.md5(b'x')\n").unwrap();
        std::fs::write(root.join("node_modules/x/b.js"), "crypto.createHash('md5')").unwrap();
        std::fs::write(root.join("src/blob.bin"), [0u8, 1, 2, 3]).unwrap();
        let r = scan(root, &ScanOptions::default()).unwrap();
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.findings[0].location.path, "src/a.py");
        assert_eq!(r.stats.skipped_binary, 1);

        let opts = ScanOptions { exclude: vec!["src/**".into()], ..Default::default() };
        assert!(scan(root, &opts).unwrap().findings.is_empty());
    }

    #[test]
    fn suppressions_are_marked_not_removed() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.py"), "import hashlib\nh = hashlib.md5(b'x')  # aegisq:ignore cache key\n").unwrap();
        let r = scan(dir.path(), &ScanOptions::default()).unwrap();
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.findings[0].suppressed.as_deref(), Some("cache key"));
        assert_eq!(r.stats.suppressed, 1);

        let audit = ScanOptions { honor_suppressions: false, ..Default::default() };
        assert!(scan(dir.path(), &audit).unwrap().findings[0].suppressed.is_none());
    }

    /// A member at an archive's root is named by what follows the last `!`
    /// of its label, so manifest and configuration rules recognise it; a
    /// file on disk with `!` in its name is not renamed.
    #[test]
    fn archive_root_members_are_named_after_the_last_bang() {
        let pom = b"<project><dependencies><dependency><groupId>org.bouncycastle</groupId>\
                    <artifactId>bcprov-jdk18on</artifactId><version>1.78</version></dependency></dependencies></project>\n";
        let manifest = |path: &str, depth: u32| {
            let mut s = binary::Session::new(OffsetDateTime::UNIX_EPOCH, false, binary::Limits::default());
            s.depth = depth;
            scan_bytes_in(path, pom, &mut ScanStats::default(), &mut s).iter().any(|f| f.detector == "manifest.dependency")
        };
        assert!(manifest("pom.xml", 0));
        assert!(manifest("lib.tar!pom.xml", 1));
        assert!(manifest("lib.tar!sub/pom.xml", 1));
        assert!(!manifest("lib.tar!pom.xml", 0), "a file on disk named lib.tar!pom.xml is not a pom.xml");
    }

    fn artefact_samples() -> Vec<(&'static str, Vec<u8>)> {
        let mut zip = b"PK\x03\x04\x14\0\0\0\x08\0".to_vec();
        zip.extend_from_slice(b"-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----\n");
        let mut elf = b"\x7fELF\x02\x01\x01\0".to_vec();
        elf.extend_from_slice(b"\0\0\0\0\0\0\0\0libcrypto.so.3\0EVP_PKEY_keygen\0");
        vec![
            ("app.jar", zip),
            ("libapp.so", elf),
            ("app.exe", binary::tests::pe_header()),
            ("layer.tar", binary::tests::tar_header()),
            ("layer.tar.gz", vec![0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 3]),
        ]
    }

    #[test]
    fn artefacts_reach_the_dispatch_hook_before_the_binary_skip() {
        for (name, bytes) in artefact_samples() {
            let mut stats = ScanStats::default();
            let mut session = binary::Session::new(OffsetDateTime::UNIX_EPOCH, true, binary::Limits::default());
            let found = scan_bytes_in(name, &bytes, &mut stats, &mut session);
            assert_eq!(session.recognised, 1, "{name}: the hook saw it");
            // Bare headers that their modules cannot read: a skipped binary file.
            assert!(found.is_empty(), "{name}: {found:?}");
            assert_eq!(stats.skipped_binary, 1, "{name}");
            assert_eq!(stats.files_scanned, 0, "{name}");
        }
        // Text is not an artefact, even when it names the magic bytes.
        let mut stats = ScanStats::default();
        let mut session = binary::Session::new(OffsetDateTime::UNIX_EPOCH, true, binary::Limits::default());
        scan_bytes_in("notes.txt", b"MZ, PK and ELF headers\n", &mut stats, &mut session);
        assert_eq!(session.recognised, 0);
    }

    #[test]
    fn artefacts_terraform_and_kms_exports_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for (name, bytes) in artefact_samples() {
            std::fs::write(root.join(name), bytes).unwrap();
        }
        std::fs::write(root.join("main.tf"), "resource \"aws_kms_key\" \"k\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\n").unwrap();
        std::fs::write(root.join("key.json"), r#"{"KeyMetadata": {"KeySpec": "RSA_2048", "KeyUsage": "ENCRYPT_DECRYPT"}}"#).unwrap();
        let r = scan(root, &ScanOptions::default()).unwrap();
        // 07-04 reads Terraform and 07-05 cloud CLI exports: one key each.
        let found: Vec<(&str, &str)> = r.findings.iter().map(|f| (f.location.path.as_str(), f.detector.as_str())).collect();
        assert_eq!(found, [("key.json", "kms-cli.aws"), ("main.tf", "terraform.aws_kms_key")]);
        // The zip sample is a bare local header (07-01 reads zip archives),
        // the ELF and PE samples are bare headers (07-02 reads executables),
        // and the tar and gzip samples are a header without a checksum and a
        // truncated stream (07-03 reads tar and gzip): each says it cannot be
        // read and stays skipped as binary.
        let mut unreadable: Vec<&str> = r.warnings.iter().map(|w| w.split(':').next().unwrap()).collect();
        unreadable.sort_unstable();
        assert_eq!(unreadable, ["app.exe", "app.jar", "layer.tar", "layer.tar.gz", "libapp.so"], "{:?}", r.warnings);
        assert!(r.warnings.iter().any(|w| w.starts_with("app.jar: not a readable zip archive")), "{:?}", r.warnings);
        assert_eq!(r.stats.files_seen, 7);
        assert_eq!(r.stats.skipped_binary, 5);
        assert_eq!(r.stats.files_scanned, 2);
        assert_eq!(r.stats.by_kind.keys().collect::<Vec<_>>(), ["kms-cli", "terraform"], "{:?}", r.stats.by_kind);

        // Artefacts are read past the text size cap; the two text files are
        // skipped as too large.
        let small = ScanOptions { max_file_bytes: 4, ..Default::default() };
        let r = scan(root, &small).unwrap();
        assert_eq!(r.stats.skipped_too_large, 2);
    }

    #[test]
    fn a_jar_on_disk_is_read_past_the_text_cap_and_its_members_scanned() {
        let dir = tempfile::tempdir().unwrap();
        let class_free = binary::archive::tests::zip_of(&[
            ("conf/k.pem", b"-----BEGIN EC PRIVATE KEY-----\nQUVHSVNR\n-----END EC PRIVATE KEY-----\n", true),
            ("big.bin", &[7u8; 4096], false),
        ]);
        std::fs::write(dir.path().join("app.jar"), &class_free).unwrap();
        let opts = ScanOptions { max_file_bytes: 1024, ..Default::default() };
        let r = scan(dir.path(), &opts).unwrap();
        assert_eq!(r.stats.skipped_too_large, 0);
        assert_eq!(r.stats.files_scanned, 1);
        assert_eq!(r.stats.by_kind.get("zip"), Some(&1));
        assert_eq!(r.findings.len(), 1, "{:?}", r.findings);
        assert_eq!(r.findings[0].location.path, "app.jar!conf/k.pem");
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        let entries: Vec<_> = std::fs::read_dir(dir.path()).unwrap().flatten().map(|e| e.file_name()).collect();
        assert_eq!(entries, ["app.jar"], "nothing was written next to the archive");
    }

    /// T33: Terraform state is skipped by default, before any rule reads it,
    /// and read only through the KMS allow-list with `include_tfstate`.
    #[test]
    fn terraform_state_is_skipped_unless_included() {
        let dir = tempfile::tempdir().unwrap();
        let state = concat!(
            r#"{"version": 4, "resources": [{"mode": "managed", "type": "tls_private_key", "name": "k", "instances": [{"attributes": "#,
            r#"{"algorithm": "RSA", "rsa_bits": 2048, "private_key_pem": "-----BEGIN RSA PRIVATE KEY-----\nQUVHSVNRLUZBS0UtS0VZLUJPRFk0\n"#,
            r#"-----END RSA PRIVATE KEY-----\n", "password": "AEGISQ-FAKE-SECRET"}}]}]}"#,
            "\n"
        );
        for name in ["terraform.tfstate", "terraform.tfstate.backup"] {
            std::fs::write(dir.path().join(name), state).unwrap();
        }
        let r = scan(dir.path(), &ScanOptions::default()).unwrap();
        assert!(r.findings.is_empty(), "{:?}", r.findings);
        assert_eq!(r.stats.skipped_excluded, 2);
        assert_eq!(r.stats.files_scanned, 0);
        assert_eq!(r.warnings.len(), 2, "{:?}", r.warnings);
        assert!(r.warnings[0].starts_with("terraform.tfstate: Terraform state skipped"), "{:?}", r.warnings);

        let opts = ScanOptions { include_tfstate: true, ..Default::default() };
        let r = scan(dir.path(), &opts).unwrap();
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        assert_eq!(r.stats.by_kind.get("terraform-state"), Some(&2));
        let rows: Vec<(&str, &str, &str)> = r
            .findings
            .iter()
            .map(|f| (f.location.path.as_str(), f.detector.as_str(), f.algorithm.as_ref().unwrap().name.as_str()))
            .collect();
        assert_eq!(
            rows,
            [
                ("terraform.tfstate", "terraform.tls_private_key", "RSA-2048"),
                ("terraform.tfstate.backup", "terraform.tls_private_key", "RSA-2048"),
            ]
        );
        let all = format!("{:?}", r.findings);
        assert!(!all.contains("QUVHSVNR") && !all.contains("AEGISQ") && !all.contains("BEGIN"), "{all}");
    }

    #[test]
    fn missing_root_is_an_error() {
        assert!(scan(Path::new("/definitely/not/here"), &ScanOptions::default()).is_err());
    }

    /// `--kms-export` never hides a finding: a named file in the tree that
    /// is not an export gets the ordinary rules, so its private-key header is
    /// still reported (it cannot be waived by naming the file).
    #[test]
    fn a_named_file_that_is_not_an_export_keeps_the_ordinary_rules() {
        let tree = tempfile::tempdir().unwrap();
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nTEST ONLY\n-----END RSA PRIVATE KEY-----\n";
        std::fs::write(tree.path().join("id_rsa.json"), pem).unwrap();
        let opts = ScanOptions { kms_exports: vec![tree.path().join("id_rsa.json")], ..Default::default() };
        let r = scan(tree.path(), &opts).unwrap();
        assert!(
            r.findings.iter().any(|f| f.location.path == "id_rsa.json" && f.detector.starts_with("pem.private-key")),
            "{:?}",
            r.findings
        );
        assert_eq!(r.stats.files_seen, 1);
        assert!(r.warnings.iter().any(|w| w.contains("key specs not read")), "{:?}", r.warnings);
    }

    /// `--kms-export`: a named file is read once, through the export
    /// allow-list only (here a PEM private-key header in it is not reported
    /// by the PEM rule), even when excluded; other named files after the walk.
    #[test]
    fn named_kms_exports_are_read_once_and_only_as_exports() {
        let tree = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let aws = r#"{"KeyMetadata": {"KeyId": "k", "KeySpec": "RSA_2048", "KeyUsage": "SIGN_VERIFY", "Description": "-----BEGIN RSA PRIVATE KEY-----"}}"#;
        std::fs::write(tree.path().join("keys.out"), aws).unwrap();
        std::fs::write(tree.path().join("keys.json"), aws).unwrap();
        std::fs::write(other.path().join("outside.txt"), aws).unwrap();
        std::fs::write(other.path().join("big.txt"), format!("[{}]", " ".repeat(64))).unwrap();
        let exports = vec![
            tree.path().join("keys.out"),
            tree.path().join("keys.json"),
            other.path().join("outside.txt"),
            tree.path().join("keys.out"),
        ];
        let opts = ScanOptions { kms_exports: exports.clone(), exclude: vec!["keys.*".into()], ..Default::default() };
        let r = scan(tree.path(), &opts).unwrap();
        let outside = other.path().join("outside.txt").to_string_lossy().replace('\\', "/");
        let found: Vec<(&str, &str)> = r.findings.iter().map(|f| (f.location.path.as_str(), f.detector.as_str())).collect();
        assert_eq!(found, [("keys.json", "kms-cli.aws"), ("keys.out", "kms-cli.aws"), (outside.as_str(), "kms-cli.aws")]);
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        assert_eq!((r.stats.files_seen, r.stats.files_scanned, r.stats.skipped_excluded), (3, 3, 0));
        assert_eq!(r.stats.by_kind.keys().collect::<Vec<_>>(), ["kms-cli"]);

        // Without a root, over the size cap, and missing.
        let only = ScanOptions { kms_exports: vec![other.path().join("big.txt")], max_file_bytes: 64, ..Default::default() };
        let r = scan_kms_exports(&only).unwrap();
        assert_eq!(r.findings.len(), 0, "{:?}", r.findings);
        assert_eq!(r.stats.skipped_too_large, 1);
        assert!(r.warnings[0].ends_with("big.txt: KMS export larger than 64 bytes; not read"), "{:?}", r.warnings);
        let only = ScanOptions { kms_exports: vec![exports[0].clone()], ..Default::default() };
        let r = scan_kms_exports(&only).unwrap();
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.root, exports[0]);
        for missing in [tree.path().join("nope.json"), tree.path().to_path_buf()] {
            let opts = ScanOptions { kms_exports: vec![missing], ..Default::default() };
            assert!(matches!(scan(tree.path(), &opts), Err(ScanError::NoSuchKmsExport(_))));
            assert!(matches!(scan_kms_exports(&opts), Err(ScanError::NoSuchKmsExport(_))));
        }
    }
}
