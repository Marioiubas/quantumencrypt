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
//! The scanner never writes, never executes project code, never makes network
//! connections, and never decodes private key material.
//!
//! Findings covered by an `aegisq:ignore` comment are marked as suppressed
//! (see [`suppress`]), not removed.

#![forbid(unsafe_code)]

pub mod ast;
pub mod deps;
#[doc(hidden)]
pub mod fuzz;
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
pub fn scan_bytes_with(rel_path: &str, bytes: &[u8], now: OffsetDateTime, syntax: bool, stats: &mut ScanStats) -> Vec<Finding> {
    let file_name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    let ext = Path::new(file_name).extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase);
    let mut kinds: Vec<&'static str> = Vec::new();
    let mut out = Vec::new();

    let looks_pem = bytes.starts_with(b"-----") || bytes.windows(11).take(4096).any(|w| w == b"-----BEGIN ");
    if matches!(ext.as_deref(), Some("der" | "cer" | "crt" | "cert")) && !looks_pem {
        let f = material::scan_der(rel_path, bytes, now);
        if !f.is_empty() {
            stats.files_scanned += 1;
            *stats.by_kind.entry("certificate".into()).or_default() += 1;
        }
        return f;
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
    if let Some(lang) = ext.as_deref().and_then(source::Lang::from_extension) {
        kinds.push(lang.label());
        let grammar = ext.as_deref().and_then(ast::Grammar::for_extension).filter(|g| g.is_enabled());
        let analysis = match grammar.filter(|_| syntax && cfg!(feature = "ast")) {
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
    if !root.exists() {
        return Err(ScanError::NoSuchRoot(root.display().to_string()));
    }
    let excludes = build_excludes(&opts.exclude)?;
    let mut stats = ScanStats::default();
    let mut findings = Vec::new();
    let mut warnings = Vec::new();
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
        stats.files_seen += 1;
        let rel = relative(&base, entry.path());
        if excludes.is_match(&rel) {
            stats.skipped_excluded += 1;
            continue;
        }
        match entry.metadata() {
            Ok(m) if m.len() > opts.max_file_bytes => {
                stats.skipped_too_large += 1;
                continue;
            }
            Err(e) => {
                warnings.push(format!("{rel}: {e}"));
                continue;
            }
            _ => {}
        }
        match std::fs::read(entry.path()) {
            Ok(bytes) => {
                let fallbacks = stats.syntax_fallbacks;
                let mut found = scan_bytes_with(&rel, &bytes, opts.now, opts.syntax_analysis, &mut stats);
                if stats.syntax_fallbacks > fallbacks {
                    warnings.push(format!("{rel}: syntax analysis failed or exceeded its time budget; line rules only"));
                }
                if opts.honor_suppressions && !found.is_empty() {
                    stats.suppressed += suppress::apply(&String::from_utf8_lossy(&bytes), &mut found);
                }
                findings.extend(found);
            }
            Err(e) => warnings.push(format!("{rel}: {e}")),
        }
    }

    Ok(ScanResult { root: root.to_path_buf(), findings, stats, warnings })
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

    #[test]
    fn missing_root_is_an_error() {
        assert!(scan(Path::new("/definitely/not/here"), &ScanOptions::default()).is_err());
    }
}
