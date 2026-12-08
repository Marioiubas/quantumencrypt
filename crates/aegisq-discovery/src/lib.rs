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
//! [`ScanOptions::include_tfstate`]; its cloud CLI export module finds
//! nothing yet.
//!
//! The scanner never writes, never executes project code, never makes network
//! connections, and never decodes private key material.
//!
//! Findings covered by an `aegisq:ignore` comment are marked as suppressed
//! (see [`suppress`]), not removed.

#![forbid(unsafe_code)]

pub mod ast;
pub mod binary;
pub mod deps;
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
/// Artefact warnings are dropped; [`scan_bytes_in`] keeps them.
pub fn scan_bytes_with(rel_path: &str, bytes: &[u8], now: OffsetDateTime, syntax: bool, stats: &mut ScanStats) -> Vec<Finding> {
    scan_bytes_in(rel_path, bytes, stats, &mut binary::Session::new(now, syntax, binary::Limits::default()))
}

/// Scan a single file's bytes, or an archive member's, within a scan's
/// [`binary::Session`] (its time, syntax setting, limits, depth and
/// warnings). `rel_path` is used for reporting only.
pub fn scan_bytes_in(rel_path: &str, bytes: &[u8], stats: &mut ScanStats, session: &mut binary::Session) -> Vec<Finding> {
    let (now, syntax) = (session.now, session.syntax);
    let file_name = rel_path.rsplit('/').next().unwrap_or(rel_path);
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
    let mut session = binary::Session::new(opts.now, opts.syntax_analysis, opts.limits);
    session.honor_suppressions = opts.honor_suppressions;
    session.include_tfstate = opts.include_tfstate;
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
            Ok(m) if m.len() > opts.max_file_bytes && !reads_large_artefact(entry.path(), m.len(), &session.budget) => {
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
            }
            Err(e) => warnings.push(format!("{rel}: {e}")),
        }
    }

    Ok(ScanResult { root: root.to_path_buf(), findings, stats, warnings })
}

/// Whether a file over the text size cap is still read: an artefact whose
/// module reads large files ([`binary::ArtefactKind::reads_large_files`]),
/// within [`binary::Limits::max_artefact_bytes`]. Only its first bytes are
/// read to tell.
fn reads_large_artefact(path: &Path, len: u64, budget: &binary::Budget) -> bool {
    use std::io::Read;
    if !binary::ArtefactKind::any_reads_large_files() || budget.check_artefact(len).is_err() {
        return false;
    }
    let mut head = Vec::with_capacity(binary::SNIFF_BYTES);
    match std::fs::File::open(path).and_then(|f| f.take(binary::SNIFF_BYTES as u64).read_to_end(&mut head)) {
        Ok(_) => binary::sniff(&head).is_some_and(binary::ArtefactKind::reads_large_files),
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
    fn the_scaffold_leaves_artefact_and_kms_scans_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for (name, bytes) in artefact_samples() {
            std::fs::write(root.join(name), bytes).unwrap();
        }
        std::fs::write(root.join("main.tf"), "resource \"aws_kms_key\" \"k\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\n").unwrap();
        std::fs::write(root.join("key.json"), r#"{"KeyMetadata": {"KeySpec": "RSA_2048", "KeyUsage": "ENCRYPT_DECRYPT"}}"#).unwrap();
        let r = scan(root, &ScanOptions::default()).unwrap();
        // 07-04 reads Terraform: main.tf's key is the only finding.
        let found: Vec<(&str, &str)> = r.findings.iter().map(|f| (f.location.path.as_str(), f.detector.as_str())).collect();
        assert_eq!(found, [("main.tf", "terraform.aws_kms_key")]);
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
        assert_eq!(r.stats.files_scanned, 1);
        assert_eq!(r.stats.by_kind.keys().collect::<Vec<_>>(), ["terraform"], "{:?}", r.stats.by_kind);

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
}
