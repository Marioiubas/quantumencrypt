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
pub mod notebook;
pub mod protocols;
pub mod source;
pub mod suppress;
mod walk;

#[cfg(test)]
#[path = "../../../testing/growth.rs"]
mod growth;

use aegisq_core::{clock, AssetKind, Finding};
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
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

/// Of [`DEFAULT_EXCLUDED_DIRS`], the ones that hold no code to inventory:
/// version-control metadata and tool caches. Skipping them does not make a
/// scan incomplete; skipping any other default-excluded directory
/// (dependencies, virtual environments, build output) does (DA-2).
pub const METADATA_DIRS: &[&str] = &[".git", ".hg", ".svn", "__pycache__", ".mypy_cache", ".idea"];

/// Source files in programming languages that AegisQ has no rules for, by
/// extension, with the language's name. Such a file is never analysed for
/// cryptography, so a scan that meets one is incomplete (DA-1). The list
/// names only languages, not data or markup formats, which hold no code.
pub const UNSUPPORTED_LANGUAGES: &[(&str, &str)] = &[
    ("swift", "swift"),
    ("dart", "dart"),
    ("ex", "elixir"),
    ("exs", "elixir"),
    ("erl", "erlang"),
    ("hrl", "erlang"),
    ("lua", "lua"),
    ("pl", "perl"),
    ("pm", "perl"),
    ("r", "r"),
    ("jl", "julia"),
    ("hs", "haskell"),
    ("clj", "clojure"),
    ("cljs", "clojure"),
    ("cljc", "clojure"),
    ("fs", "fsharp"),
    ("fsx", "fsharp"),
    ("vb", "visual-basic"),
    ("ps1", "powershell"),
    ("psm1", "powershell"),
    ("sh", "shell"),
    ("bash", "shell"),
    ("zsh", "shell"),
    ("ksh", "shell"),
    ("bat", "batch"),
    ("cmd", "batch"),
    ("zig", "zig"),
    ("nim", "nim"),
    ("cr", "crystal"),
    ("ml", "ocaml"),
    ("mli", "ocaml"),
    ("elm", "elm"),
    ("tcl", "tcl"),
    ("cob", "cobol"),
    ("cbl", "cobol"),
    ("f90", "fortran"),
    ("adb", "ada"),
    ("ads", "ada"),
    ("pas", "pascal"),
    ("vue", "vue"),
    ("svelte", "svelte"),
    ("astro", "astro"),
];

/// The language without rules that a file extension names, if any.
pub fn unsupported_language(ext: &str) -> Option<&'static str> {
    let ext = ext.to_ascii_lowercase();
    UNSUPPORTED_LANGUAGES.iter().find(|(e, _)| *e == ext).map(|(_, l)| *l)
}

/// The most directories [`ScanStats::skipped_directories`] lists; the rest
/// are counted in `skipped_directories_total` only.
pub const MAX_LISTED_DIRS: usize = 100;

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
    /// The program, with its arguments, that parses source in a process of its
    /// own ([`ast::process`]): one that calls [`ast::process::serve`]. A crash
    /// of the C parser then costs one file its syntax analysis, not the scan.
    /// `None` (the default) parses in this process.
    pub parser: Option<(PathBuf, Vec<String>)>,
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
            parser: None,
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
    /// Files and archive members in a language without rules, by language
    /// ([`UNSUPPORTED_LANGUAGES`]): not analysed for cryptography (DA-1).
    pub unsupported_languages: BTreeMap<String, usize>,
    /// Text files that no detector recognised (documentation, data,
    /// formats without rules). Neither scanned nor a language AegisQ
    /// knows to hold code.
    pub not_recognised: usize,
    /// Files that could not be opened or read (permissions, a file swapped
    /// for a link, I/O errors), or that are in a format AegisQ reads but did
    /// not parse or were not read in full (DA-9); each also has a warning.
    pub skipped_unreadable: usize,
    /// Directories that could not be listed or opened; each also has a
    /// warning.
    pub skipped_unlistable_dirs: usize,
    /// Symbolic links, FIFOs, sockets and devices met by the walk: never
    /// followed or read (AQ-08).
    pub skipped_links_and_special: usize,
    /// Directories not entered (relative paths, at most [`MAX_LISTED_DIRS`]):
    /// the default-excluded ones without `--include-vendored` (DA-2). The
    /// files inside them are not counted anywhere: the walk does not enter
    /// them.
    pub skipped_directories: Vec<String>,
    /// All directories not entered, listed or not.
    pub skipped_directories_total: usize,
    /// Of those, directories that may hold code (dependencies, virtual
    /// environments, build output), as opposed to [`METADATA_DIRS`], and
    /// that no `--exclude` pattern declares out of scope.
    pub skipped_code_directories: usize,
    /// Directories not entered that may hold code but that an `--exclude`
    /// pattern matches: declared out of scope, not a coverage failure.
    pub skipped_excluded_directories: usize,
    /// Of `skipped_excluded`, Terraform state files skipped because
    /// `--include-tfstate` was not given.
    pub skipped_tfstate: usize,
    /// Members, image layers and parts of archives and executables that
    /// were not analysed: encrypted, unreadable, over a size cap, nested too
    /// deep, or left when a limit stopped the walk (DA-6). Each is named by
    /// a warning, except those past an archive's warning cap. Left out of
    /// the JSON stats when zero.
    #[serde(skip_serializing_if = "is_zero")]
    pub artefact_parts_not_analysed: usize,
    /// Archives and compressed files in a format AegisQ does not read (xz,
    /// bzip2, zstd, 7z, rar, ar, a gzip stream that holds no tar...), by
    /// format: their content is not analysed (DA-7). Left out of the JSON
    /// stats when empty.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub unread_archives: BTreeMap<String, usize>,
    /// Calls that select an algorithm at run time from a value the scan
    /// could not resolve (COMPLETENESS_MATRIX C16): uncertainty records,
    /// not findings and not coverage failures. In the report's coverage,
    /// not in the JSON stats.
    #[serde(skip)]
    pub runtime_selections: Vec<source::dynamic::RuntimeSelection>,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// What a coverage gap is: an unexpected failure that makes the scan
/// incomplete, or an intentional, documented exclusion from its scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum GapClass {
    /// Something the declared scope covers was not analysed: the scan is
    /// incomplete, and a missing finding proves nothing about it.
    Failure,
    /// Left out by the declared scope: by a flag the user gave, or by a
    /// documented default. Not analysed, but not a coverage failure.
    ScopeExclusion,
    /// Analysed, but what it uses could not be resolved: an algorithm
    /// selected at run time. Neither a finding nor a coverage failure, and
    /// never evidence that nothing is there.
    Uncertain,
}

/// One kind of thing a scan did not analyse, with how many and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CoverageGap {
    pub class: GapClass,
    /// Stable, kebab-case: `unsupported-language`, `dependency-directory`,
    /// `too-large`, `unreadable`, `unlistable-directory`,
    /// `syntax-fallback`, `artefact-content`, `unread-archive`,
    /// `nothing-analysed`; `excluded-path`, `excluded-directory`,
    /// `terraform-state`, `metadata-directory`, `binary`,
    /// `not-recognised`, `link-or-special`.
    pub kind: &'static str,
    pub count: usize,
    /// One human-readable line.
    pub detail: String,
    /// For a scope exclusion: the flag or the documented default that
    /// declared it.
    pub declared_by: Option<&'static str>,
}

/// The source languages AegisQ has rules for, by the labels of
/// `stats.by_kind` (`jvm` is Java, Kotlin, Scala and Groovy; `javascript`
/// includes TypeScript; `c` includes C++ and Objective-C): with the
/// configuration, manifest, certificate, key, binary and archive formats
/// it reads, the scope against which a scan's completeness is measured.
pub const LANGUAGES_WITH_RULES: &[&str] = &["c", "csharp", "go", "javascript", "jvm", "php", "python", "ruby", "rust", "solidity"];

impl ScanStats {
    /// Add an archive member's coverage failures (`member`, the stats it
    /// was scanned with) to this scan's: its language when AegisQ has no
    /// rules for it, a syntax-analysis fallback, content that was not read,
    /// and a binary or Terraform state that is out of scope. Its other counts
    /// describe the member, not the files of the scan, and are not added.
    pub(crate) fn add_member_failures(&mut self, member: &ScanStats) {
        for (lang, n) in &member.unsupported_languages {
            *self.unsupported_languages.entry(lang.clone()).or_default() += n;
        }
        self.syntax_fallbacks += member.syntax_fallbacks;
        self.skipped_unreadable += member.skipped_unreadable;
        // Not failures, but out of the scan's scope as they are on disk.
        self.skipped_binary += member.skipped_binary;
        self.skipped_excluded += member.skipped_tfstate;
        self.skipped_tfstate += member.skipped_tfstate;
        for (format, n) in &member.unread_archives {
            *self.unread_archives.entry(format.clone()).or_default() += n;
        }
        self.runtime_selections.extend(member.runtime_selections.iter().cloned());
    }

    /// Everything this scan did not analyse, failures first, one entry per
    /// kind. A scan with any [`GapClass::Failure`] is incomplete.
    pub fn coverage_gaps(&self) -> Vec<CoverageGap> {
        let mut out = Vec::new();
        let fail = |kind, count, detail: String| CoverageGap { class: GapClass::Failure, kind, count, detail, declared_by: None };
        let n: usize = self.unsupported_languages.values().sum();
        if n > 0 {
            let by: Vec<String> = self.unsupported_languages.iter().map(|(l, c)| format!("{l} {c}")).collect();
            out.push(fail(
                "unsupported-language",
                n,
                format!("{n} {} in languages AegisQ has no rules for ({})", plural(n, "file", "files"), by.join(", ")),
            ));
        }
        if self.skipped_code_directories > 0 {
            let n = self.skipped_code_directories;
            out.push(fail(
                "dependency-directory",
                n,
                format!(
                    "{n} dependency or build {} not entered (listed in stats.skipped_directories; --include-vendored \
                     scans them, --exclude declares them out of scope)",
                    plural(n, "directory was", "directories were")
                ),
            ));
        }
        let n: usize = self.unread_archives.values().sum();
        if n > 0 {
            let by: Vec<String> = self.unread_archives.iter().map(|(f, c)| format!("{f} {c}")).collect();
            out.push(fail(
                "unread-archive",
                n,
                format!(
                    "{n} {} in a format AegisQ does not read ({}): content not analysed",
                    plural(n, "archive or compressed file", "archives or compressed files"),
                    by.join(", ")
                ),
            ));
        }
        if self.files_scanned == 0 {
            out.push(fail(
                "nothing-analysed",
                0,
                format!("no file was analysed ({} seen): a scan that read nothing is not evidence about anything", self.files_seen),
            ));
        }
        if self.artefact_parts_not_analysed > 0 {
            let n = self.artefact_parts_not_analysed;
            out.push(fail(
                "artefact-content",
                n,
                format!(
                    "{n} {} of archives, image layers or executables not analysed: encrypted, unreadable, over a \
                     size cap, nested too deep or past a limit (see warnings)",
                    plural(n, "member or part", "members or parts")
                ),
            ));
        }
        for (kind, n, one, many, why) in [
            ("too-large", self.skipped_too_large, "file", "files", "over the size limit"),
            ("unreadable", self.skipped_unreadable, "file", "files", "could not be read, or not in full (see warnings)"),
            ("unlistable-directory", self.skipped_unlistable_dirs, "directory", "directories", "could not be listed (see warnings)"),
            (
                "syntax-fallback",
                self.syntax_fallbacks,
                "file",
                "files",
                "got line rules only: syntax analysis failed or ran out of time (see warnings)",
            ),
        ] {
            if n > 0 {
                out.push(fail(kind, n, format!("{n} {} {why}", plural(n, one, many))));
            }
        }
        // Saturating: `ScanStats` is public, and stats built by hand need not
        // keep total >= parts; a wrapped count would read as millions.
        let metadata =
            self.skipped_directories_total.saturating_sub(self.skipped_code_directories).saturating_sub(self.skipped_excluded_directories);
        let by_user = self.skipped_excluded.saturating_sub(self.skipped_tfstate);
        for (kind, n, one, many, what, declared_by) in [
            ("excluded-path", by_user, "file", "files", "matched --exclude", "--exclude"),
            (
                "excluded-directory",
                self.skipped_excluded_directories,
                "dependency or build directory",
                "dependency or build directories",
                "not entered, matched by --exclude",
                "--exclude",
            ),
            (
                "terraform-state",
                self.skipped_tfstate,
                "Terraform state file",
                "Terraform state files",
                "not read: state can hold secrets in plain text",
                "default; --include-tfstate reads key specs from it",
            ),
            (
                "metadata-directory",
                metadata,
                "version-control or tool-cache directory",
                "version-control or tool-cache directories",
                "not entered",
                "default: version-control and tool-cache directories",
            ),
            ("binary", self.skipped_binary, "file", "files", "binary, in no format AegisQ reads", "default: binary formats without rules"),
            (
                "not-recognised",
                self.not_recognised,
                "file",
                "files",
                "text that no detector recognised",
                "default: text formats without rules",
            ),
            (
                "link-or-special",
                self.skipped_links_and_special,
                "symbolic link or special file",
                "symbolic links or special files",
                "never followed",
                "default: links and special files are never followed",
            ),
        ] {
            if n > 0 {
                out.push(CoverageGap {
                    class: GapClass::ScopeExclusion,
                    kind,
                    count: n,
                    detail: format!("{n} {}: {what}", plural(n, one, many)),
                    declared_by: Some(declared_by),
                });
            }
        }
        let n = self.runtime_selections.len();
        if n > 0 {
            let mut by: BTreeMap<&str, usize> = BTreeMap::new();
            for r in &self.runtime_selections {
                *by.entry(r.api).or_default() += 1;
            }
            let by: Vec<String> = by.iter().map(|(a, c)| format!("{a} {c}")).collect();
            out.push(CoverageGap {
                class: GapClass::Uncertain,
                kind: source::dynamic::KIND,
                count: n,
                detail: format!(
                    "{n} {} at run time from a value the scan did not resolve ({}): what {} is unknown, not safe",
                    plural(n, "call selects its algorithm", "calls select their algorithm"),
                    by.join(", "),
                    plural(n, "it uses", "they use")
                ),
                declared_by: None,
            });
        }
        out
    }

    /// The [`GapClass::Failure`] lines of [`Self::coverage_gaps`]: why this
    /// scan is incomplete; empty when it is complete for its declared scope.
    pub fn incomplete_because(&self) -> Vec<String> {
        self.coverage_gaps().into_iter().filter(|g| g.class == GapClass::Failure).map(|g| g.detail).collect()
    }
}

fn plural(n: usize, one: &'static str, many: &'static str) -> &'static str {
    if n == 1 {
        one
    } else {
        many
    }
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

/// Whether a file of this name holds OpenSSH public keys, one a line.
fn is_ssh_key_file(file_name: &str) -> bool {
    let name = file_name.to_ascii_lowercase();
    name.ends_with(".pub") || name.starts_with("authorized_keys") || name.starts_with("known_hosts")
}

/// A file whose name says that it holds a key, a certificate or a list of
/// them. One of these that is not read is a coverage failure, not a binary
/// file out of scope.
fn is_key_file(ext: Option<&str>) -> bool {
    matches!(
        ext,
        Some(
            "pem"
                | "der"
                | "cer"
                | "crt"
                | "cert"
                | "ca"
                | "csr"
                | "crl"
                | "key"
                | "priv"
                | "pub"
                | "p7b"
                | "p7c"
                | "p8"
                | "pk8"
                | "p12"
                | "pfx"
                | "ppk"
                | "pvk"
                | "snk"
                | "keytab"
        )
    )
}

/// Whether there is a PEM header anywhere in `bytes`, or in the text they
/// are the UTF-16 of.
fn has_pem_header(bytes: &[u8]) -> bool {
    static HEADER: LazyLock<regex::bytes::Regex> = LazyLock::new(|| regex::bytes::Regex::new("-----BEGIN ").unwrap());
    HEADER.is_match(bytes) || utf16_text(bytes).is_some_and(|t| t.contains("-----BEGIN "))
}

/// A file that is PEM and does not only quote it.
fn is_pem_file(text: &str, ext: Option<&str>) -> bool {
    text.trim_start_matches('\u{feff}').trim_start().starts_with("-----BEGIN ")
        || matches!(ext, Some("pem" | "der" | "cer" | "crt" | "cert" | "csr" | "crl"))
}

/// The findings of the PEM blocks in `text`, and whether all were read. A
/// block is not read when its kind is not one AegisQ decodes (a certificate
/// request, a CRL, DH parameters, ...) or it does not decode (C29). In a PEM
/// file every header counts. Another file may only quote one: there a block
/// counts when it holds data.
fn pem_section(rel_path: &str, text: &str, ext: Option<&str>, now: OffsetDateTime, session: &mut binary::Session) -> (Vec<Finding>, bool) {
    let read = material::read_pem_text(rel_path, text, now);
    let unread = if is_pem_file(text, ext) { read.unread } else { read.unread_data };
    if unread > 0 {
        session.warn(
            rel_path,
            format_args!("{unread} of {} PEM blocks not analysed: of a kind AegisQ does not read, or not readable", read.blocks),
        );
    }
    (read.findings, unread == 0)
}

fn is_binary(bytes: &[u8]) -> bool {
    bytes.iter().take(8192).any(|b| *b == 0)
}

/// A file's text: UTF-16 with a byte-order mark decoded (DA-7: such files,
/// common for C# and PowerShell on Windows, hold NUL bytes and were skipped
/// as binary), anything else read as UTF-8 with invalid bytes replaced.
/// Line breaks are kept, so line numbers are the file's. The mark itself is no
/// part of the text: what is only read at the start of a line would not be found
/// on the first one.
pub(crate) fn decoded_text(bytes: &[u8]) -> std::borrow::Cow<'_, str> {
    let unmarked = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    utf16_text(bytes).map_or_else(|| String::from_utf8_lossy(unmarked), std::borrow::Cow::Owned)
}

/// [`decoded_text`] of a JSON file, without the NUL bytes that make it look
/// binary, and whether there were any. UTF-16 that starts with something else
/// than an object is ASCII then; with NUL bytes it is not JSON.
pub(crate) fn json_text(bytes: &[u8]) -> (std::borrow::Cow<'_, str>, bool) {
    let text = decoded_text(bytes);
    if utf16_text(bytes).is_none() && is_binary(bytes) {
        return (text.replace('\0', "").into(), true);
    }
    (text, false)
}

/// The warning for a file that [`json_text`] took NUL bytes out of.
pub(crate) const NUL_IN_JSON: &str = "JSON with NUL bytes, or in an encoding AegisQ does not know: read without them";

/// [`decoded_text`] of the file or archive member `path`. In source code a
/// lone carriage return ends a line too, as the languages have it, so that
/// findings and `aegisq:ignore` comments count lines alike. Other formats
/// keep the text as it is: to sshd, for one, it does not end a comment.
pub(crate) fn file_text<'a>(path: &str, bytes: &'a [u8]) -> std::borrow::Cow<'a, str> {
    let text = decoded_text(bytes);
    if source_language(path, bytes).is_none() {
        return text;
    }
    match source::line_ends(&text) {
        std::borrow::Cow::Owned(t) => std::borrow::Cow::Owned(t),
        std::borrow::Cow::Borrowed(_) => text,
    }
}

/// The language of a source file, by its extension, or its `#!` line if it
/// has none.
fn source_language(path: &str, bytes: &[u8]) -> Option<source::Lang> {
    let name = path.rsplit(['/', '!']).next()?;
    match Path::new(name).extension() {
        Some(ext) => source::Lang::from_extension(ext.to_str()?),
        None => source::Lang::from_extension(shebang_ext(bytes)?),
    }
}

/// Where the data behind a script starts, if there is any: at a line that
/// starts as an archive does, or else at the first NUL byte. Of a program that
/// only names a language by its extension, not in its `#!` line, too.
fn data_behind_script(path: &str, bytes: &[u8]) -> Option<usize> {
    if !bytes.starts_with(b"#!") && (source_language(path, bytes).is_none() || is_transport_stream(bytes)) || utf16_text(bytes).is_some() {
        return None;
    }
    // `unread_archive_format` knows text headers too, which a script may quote.
    let binary = |rest: &[u8]| {
        unread_archive_format(rest).is_some_and(|f| match f {
            "bzip2" => rest[4..].starts_with(b"1AY&SY"),
            _ => !rest[..2].iter().all(u8::is_ascii_graphic),
        })
    };
    let nul = bytes.iter().position(|&b| b == 0);
    let text = &bytes[..nul.map_or(bytes.len(), |at| (at + 8).min(bytes.len()))];
    let line = text.iter().enumerate().filter(|(_, b)| **b == b'\n').map(|(i, _)| i + 1).find(|&at| binary(&bytes[at..]));
    line.or(nul)
}

/// Whether `bytes`, of a file named `*.ts`, are an MPEG transport stream
/// (188-byte packets that start with a sync byte), not TypeScript.
fn is_transport_stream(bytes: &[u8]) -> bool {
    bytes.first() == Some(&0x47) && bytes.get(188) == Some(&0x47)
}

fn utf32(bytes: &[u8], number: fn([u8; 4]) -> u32) -> String {
    bytes.as_chunks::<4>().0.iter().map(|&c| char::from_u32(number(c)).unwrap_or(char::REPLACEMENT_CHARACTER)).collect()
}

/// The text of UTF-16 with a byte-order mark, or of JSON without one, and of
/// UTF-32 with one.
fn utf16_text(bytes: &[u8]) -> Option<String> {
    let (little, bytes) = match bytes {
        // The marks of UTF-32: a character is a number of four bytes.
        [0xFF, 0xFE, 0, 0, rest @ ..] => return Some(utf32(rest, u32::from_le_bytes)),
        [0, 0, 0xFE, 0xFF, rest @ ..] => return Some(utf32(rest, u32::from_be_bytes)),
        [0xFF, 0xFE, rest @ ..] => (true, rest),
        [0xFE, 0xFF, rest @ ..] => (false, rest),
        // A JSON object or list without the mark: its first two characters
        // are ASCII, which tells the encoding (RFC 4627, section 3).
        [b'{' | b'[', 0, 1..=0x7f, 0, ..] => (true, bytes),
        [0, b'{' | b'[', 0, 1..=0x7f, ..] => (false, bytes),
        _ => return None,
    };
    let units = bytes.as_chunks::<2>().0.iter().map(|&c| if little { u16::from_le_bytes(c) } else { u16::from_be_bytes(c) });
    Some(char::decode_utf16(units).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)).collect())
}

/// The archive or compression format of `bytes` when it is one AegisQ does
/// not read (DA-7): its content is not analysed, which before read as a
/// binary file, a declared scope exclusion. Gzip reaches here only when it
/// does not hold a readable tar.
fn unread_archive_format(bytes: &[u8]) -> Option<&'static str> {
    const MAGIC: &[(&[u8], &str)] = &[
        (b"\x1f\x8b", "gzip"),
        (b"\xfd7zXZ\x00", "xz"),
        (b"\x28\xb5\x2f\xfd", "zstd"),
        (b"7z\xbc\xaf\x27\x1c", "7z"),
        (b"Rar!\x1a\x07", "rar"),
        (b"\x04\x22\x4d\x18", "lz4"),
        (b"LZIP", "lzip"),
        (b"\x1f\x9d", "compress"),
        (b"MSCF\x00\x00\x00\x00", "cab"),
        (b"xar!", "xar"),
        (b"!<arch>\n", "ar"),
        (b"\xed\xab\xee\xdb", "rpm"),
        (b"hsqs", "squashfs"),
        (b"sqsh", "squashfs"),
        (b"\xc7\x71", "cpio"),
        (b"\x71\xc7", "cpio"),
    ];
    // The text headers of a cpio are octal or hexadecimal digits throughout,
    // and an ISO 9660 image says what it is at its 17th sector.
    let digits = |n: usize| bytes.get(6..n).is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit));
    if (bytes.starts_with(b"070701") || bytes.starts_with(b"070702")) && digits(110) || bytes.starts_with(b"070707") && digits(76) {
        return Some("cpio");
    }
    if bytes.get(0x8001..0x8006) == Some(b"CD001".as_slice()) {
        return Some("iso9660");
    }
    if bytes.len() >= 4 && bytes.starts_with(b"BZh") && bytes[3].is_ascii_digit() {
        return Some("bzip2");
    }
    MAGIC.iter().find(|(m, _)| bytes.starts_with(m)).map(|(_, f)| *f)
}

/// The extension whose rules an extensionless script gets from its `#!`
/// line (DA-7): `#!/usr/bin/env python3` is Python. Interpreters of
/// languages without rules map to their extension, so the file is counted
/// as that language; an interpreter on no list gives `None`.
fn shebang_ext(bytes: &[u8]) -> Option<&'static str> {
    let first = bytes.strip_prefix(b"#!")?;
    let line = &first[..first.iter().position(|&b| b == b'\n').unwrap_or(first.len()).min(256)];
    let line = std::str::from_utf8(line).ok()?;
    let mut words = line.split_whitespace();
    let mut prog = words.next()?.rsplit('/').next()?;
    if prog == "env" {
        prog = words.find(|w| !w.starts_with('-') && !w.contains('='))?;
        prog = prog.rsplit('/').next()?;
    }
    let name = prog.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    Some(match name {
        "python" | "pypy" | "ipython" => "py",
        "node" | "nodejs" | "deno" | "bun" => "js",
        "ts-node" | "tsx" => "ts",
        "ruby" | "jruby" => "rb",
        "php" => "php",
        "groovy" => "groovy",
        "kotlin" => "kts",
        "scala" => "scala",
        "perl" => "pl",
        "sh" | "bash" | "dash" | "ash" | "zsh" | "ksh" | "mksh" | "busybox" => "sh",
        "pwsh" | "powershell" => "ps1",
        "lua" | "luajit" => "lua",
        "Rscript" => "r",
        "tclsh" | "wish" => "tcl",
        "elixir" => "exs",
        "escript" => "erl",
        "julia" => "jl",
        "runghc" | "runhaskell" => "hs",
        _ => return None,
    })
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
///
/// A panic while the file is analysed (a fault in AegisQ) ends no more than
/// this file: see [`guarded_file`]. A member has what is left of its time
/// ([`guarded_member`]).
pub fn scan_bytes_in(rel_path: &str, bytes: &[u8], stats: &mut ScanStats, session: &mut binary::Session) -> Vec<Finding> {
    guarded_for(time_left(), rel_path, stats, session, |stats, session| scan_bytes_xref(rel_path, bytes, stats, session, None))
        .unwrap_or_default()
}

/// What a file that failed changes in the state of a scan, as it was before.
struct Before {
    stats: ScanStats,
    selections: usize,
    depth: u32,
    prefixes: u32,
    recognised: usize,
    handled: usize,
    weighed: usize,
    full: bool,
    ai_assets: usize,
}

impl Before {
    fn new(stats: &mut ScanStats, session: &binary::Session) -> Before {
        // The two lists that grow with the scan are only added to.
        let selections = std::mem::take(&mut stats.runtime_selections);
        let directories = std::mem::take(&mut stats.skipped_directories);
        let before = Before {
            stats: stats.clone(),
            selections: selections.len(),
            depth: session.depth,
            prefixes: session.prefixes,
            recognised: session.recognised,
            handled: session.handled,
            weighed: session.weighed,
            full: session.full,
            ai_assets: session.ai_assets.len(),
        };
        stats.runtime_selections = selections;
        stats.skipped_directories = directories;
        before
    }

    /// What was used up, warned of or counted as not analysed stays: it is
    /// true of the part that was read.
    fn restore(self, stats: &mut ScanStats, session: &mut binary::Session) {
        let mut selections = std::mem::take(&mut stats.runtime_selections);
        selections.truncate(self.selections);
        let directories = std::mem::take(&mut stats.skipped_directories);
        *stats = ScanStats { runtime_selections: selections, skipped_directories: directories, ..self.stats };
        session.depth = self.depth;
        session.prefixes = self.prefixes;
        session.recognised = self.recognised;
        session.handled = self.handled;
        session.weighed = self.weighed;
        session.full = self.full;
        session.ai_assets.truncate(self.ai_assets);
    }
}

/// What is said of a file or a member that [`guarded_file`] gave up on. Never
/// the message of the panic: it can quote the file. The fuzz targets look for
/// the words "a fault in AegisQ".
pub(crate) const FAULT: &str = "the analysis failed (a fault in AegisQ): what is in it is not reported, or not in full";

/// The same when the time of the file, or of the archive around it, was up
/// ([`FILE_SECONDS`], [`binary::Budget::time_left`]).
const TOO_LONG: &str = "the analysis took too long and was stopped: what is in it is not reported, or not in full";

/// What is said once of an archive whose time was up before all was read.
const ARCHIVE_TOO_LONG: &str = "the archive or image around it took too long: neither this member nor those after it were analysed";

/// How long the rules may read one file, or one file in an archive. A file of
/// the largest size takes a few seconds; only crafted ones come near this.
const FILE_SECONDS: u64 = 120;

fn file_time() -> std::time::Duration {
    #[cfg(test)]
    if let Some(limit) = faults::time() {
        return limit;
    }
    std::time::Duration::from_secs(FILE_SECONDS)
}

/// Run `f`, a step in the analysis of the file `rel_path`. If it panics, that
/// is a fault in AegisQ, and one file must not end the scan of all others, nor
/// hold it for longer than [`FILE_SECONDS`]:
/// the counts go back to what they were, the file is counted as not read,
/// which makes the scan incomplete, a warning names it, and the result is
/// `None`.
///
/// It cannot catch what ends the process: memory that runs out, a stack
/// overflow, an abort in C code.
fn guarded_file<T>(
    rel_path: &str,
    stats: &mut ScanStats,
    session: &mut binary::Session,
    f: impl FnOnce(&mut ScanStats, &mut binary::Session) -> T,
) -> Option<T> {
    session.budget.end_artefact();
    guarded_for(file_time(), rel_path, stats, session, f)
}

/// [`guarded_file`] for a member of an archive or image, which has no more
/// time than is left for all members of the top-level artefact.
pub(crate) fn guarded_member<T>(
    label: &str,
    stats: &mut ScanStats,
    session: &mut binary::Session,
    f: impl FnOnce(&mut ScanStats, &mut binary::Session) -> T,
) -> Option<T> {
    let left = session.budget.time_left();
    if left.is_some_and(|left| left.is_zero()) && !THROUGH.with(std::cell::Cell::get) {
        stats.skipped_unreadable += 1;
        if session.budget.first_late() {
            session.warn(label, ARCHIVE_TOO_LONG);
        }
        return None;
    }
    guarded_for(left.map_or(file_time(), |left| left.min(file_time())), label, stats, session, f)
}

fn guarded_for<T>(
    time: std::time::Duration,
    rel_path: &str,
    stats: &mut ScanStats,
    session: &mut binary::Session,
    f: impl FnOnce(&mut ScanStats, &mut binary::Session) -> T,
) -> Option<T> {
    let before = Before::new(stats, session);
    let result = guarded_quietly_for(time, || f(stats, session));
    if let Err(why) = result {
        before.restore(stats, session);
        stats.skipped_unreadable += 1;
        session.warn(rel_path, if why == Fault::Time { TOO_LONG } else { FAULT });
    }
    result.ok()
}

/// Where a test makes the analysis of a file panic.
#[cfg(test)]
pub(crate) mod faults {
    thread_local! {
        static FAULT: std::cell::RefCell<Option<(&'static str, String)>> = const { std::cell::RefCell::new(None) };
    }

    /// Panic at `place` in the file whose path ends in `file`.
    pub(crate) fn set(place: &'static str, file: &str) {
        FAULT.with(|f| *f.borrow_mut() = Some((place, file.into())));
    }

    pub(crate) fn at(place: &str, file: &str) {
        let hit = FAULT.with(|f| f.borrow().as_ref().is_some_and(|(p, name)| *p == place && file.ends_with(name.as_str())));
        while hit && time().is_some() {
            aegisq_core::clock::tick();
        }
        assert!(!hit, "SECRET-CONTENT of {file}");
    }

    thread_local! {
        static TIME: std::cell::Cell<Option<std::time::Duration>> = const { std::cell::Cell::new(None) };
        static ARTEFACT: std::cell::Cell<Option<std::time::Duration>> = const { std::cell::Cell::new(None) };
    }

    /// Give the members of each archive this time together.
    pub(crate) fn set_artefact_time(limit: Option<std::time::Duration>) {
        ARTEFACT.set(limit);
    }

    pub(crate) fn artefact_time() -> Option<std::time::Duration> {
        ARTEFACT.get()
    }

    /// Give each file this time, and let the fault be a loop without an end.
    pub(crate) fn set_time(limit: Option<std::time::Duration>) {
        TIME.set(limit);
    }

    pub(crate) fn time() -> Option<std::time::Duration> {
        TIME.get()
    }
}

/// [`scan_bytes_in`], recording in `xref` what helper following across
/// files needs from a source file (files on disk only, not archive
/// members).
fn scan_bytes_xref(
    rel_path: &str,
    bytes: &[u8],
    stats: &mut ScanStats,
    session: &mut binary::Session,
    xref: Option<&mut source::CrossFile>,
) -> Vec<Finding> {
    #[cfg(test)]
    faults::at("start", rel_path);
    let (now, syntax) = (session.now, session.syntax);
    // A member's label is `archive!path/in/archive`: a member at the
    // archive's root is named by what follows the last `!`.
    let file_name = match session.depth {
        0 => rel_path.rsplit('/').next(),
        _ => rel_path.rsplit(['/', '!']).next(),
    }
    .unwrap_or(rel_path);
    let ext = Path::new(file_name).extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase);
    // An extensionless script names its language in its `#!` line (DA-7); one
    // in front of a zip archive does whatever the archive is called.
    let shebang = || shebang_ext(bytes).map(str::to_string);
    let ext = if session.prefixes > 0 { shebang().or(ext) } else { ext.or_else(shebang) };
    let mut kinds: Vec<&'static str> = Vec::new();
    let mut out = Vec::new();

    // Terraform state can hold secrets and private keys in plain text: no
    // rule reads it, and only the KMS allow-list does with --include-tfstate.
    if kms::terraform::is_state_file(file_name) {
        if !session.include_tfstate {
            stats.skipped_excluded += 1;
            stats.skipped_tfstate += 1;
            session.warn(
                rel_path,
                "Terraform state skipped: it can hold secrets and private keys in plain text \
                 (--include-tfstate reads key specs from it through an allow-list)",
            );
            return out;
        }
        // State that does not parse, or in another format version, gives a
        // warning and nothing else: it was not read (DA-9).
        let state = kms::terraform::scan_state(rel_path, &String::from_utf8_lossy(bytes), session);
        if state.unread {
            stats.skipped_unreadable += 1;
        }
        if let Some(found) = state.scanned {
            stats.files_scanned += 1;
            *stats.by_kind.entry(found.kind.into()).or_default() += 1;
            out = found.findings;
        }
        return out;
    }

    // A key store on disk, as in an archive: by its leading bytes, whatever
    // its name, and never opened (COMPLETENESS_MATRIX C30). Members were
    // already checked by `binary::jar::scan_member`.
    // So is a class file: its string constants (C31). Either may be the start
    // of a file that holds something else as well.
    if let Some(claim) = binary::jar::claim(rel_path, bytes, session) {
        let claimed = claim.claimed();
        match claim.unread {
            Some(why) => {
                stats.skipped_unreadable += 1;
                session.warn(rel_path, why);
            }
            None => {
                stats.files_scanned += 1;
                *stats.by_kind.entry(claim.kind.into()).or_default() += 1;
            }
        }
        let mut found = claim.findings;
        binary::scan_behind(rel_path, bytes, claimed, stats, session, &mut found);
        return found;
    }

    let certificate_name = matches!(ext.as_deref(), Some("der" | "cer" | "crt" | "cert"));
    // DER whatever the name: `server.key`, `k.p8` and a file without an
    // extension hold keys and certificates as well as `ca.der` does.
    // One that is an archive or an executable is read as that.
    let der_name = certificate_name && !bytes.is_empty() && !has_pem_header(bytes) && !binary::is_artefact(bytes);
    if der_name || material::starts_as_der(bytes) {
        let mut read = material::read_der(rel_path, bytes, now);
        if read.findings.is_empty() && der_name {
            stats.skipped_unreadable += 1;
            session.warn(rel_path, "not a readable X.509 certificate (DER or PEM): its content was not analysed");
            return out;
        }
        if !read.findings.is_empty() {
            stats.files_scanned += 1;
            let certificate = read.findings.iter().any(|f| matches!(f.asset, AssetKind::Certificate(_)));
            *stats.by_kind.entry(if certificate { "certificate" } else { "der-key" }.into()).or_default() += 1;
            if read.unread > 0 {
                stats.skipped_unreadable += 1;
                session.warn(
                    rel_path,
                    format_args!("{} of {} DER objects not analysed, or not in full: not readable", read.unread, read.blocks),
                );
            }
            // What follows the objects is counted there.
            let claimed = binary::archive::Claimed { end: bytes.len(), searched: false };
            binary::scan_behind(rel_path, bytes, claimed, stats, session, &mut read.findings);
            return read.findings;
        }
    }
    if let Some(read) = material::read_openpgp(rel_path, bytes).or_else(|| material::read_windows_key(rel_path, bytes)) {
        stats.files_scanned += 1;
        *stats.by_kind.entry("private-key".into()).or_default() += 1;
        if read.unread > 0 {
            stats.skipped_unreadable += 1;
            session.warn(rel_path, "a file of keys: not all of it was analysed");
        }
        return read.findings;
    }
    // Archives, executables and image layers, before the binary-file skip.
    let counted = session.not_analysed;
    let recognised = session.recognised;
    if let Some(found) = binary::dispatch(rel_path, bytes, stats, session) {
        stats.files_scanned += 1;
        *stats.by_kind.entry(found.kind.into()).or_default() += 1;
        return found.findings;
    }
    // An archive its reader could not read is already counted (DA-6).
    if let Some(format) = unread_archive_format(bytes).filter(|_| session.not_analysed == counted) {
        *stats.unread_archives.entry(format.into()).or_default() += 1;
        session.warn(
            rel_path,
            format_args!("a {format} archive or compressed file, a format AegisQ does not read: its content was not analysed"),
        );
        return out;
    }
    // A file or member read past the text cap because it looked like an
    // artefact, by its first bytes or its last, and is not one, or what is in
    // front of one: no reason to give the text rules more than they take from
    // any other file.
    let max_text = if session.depth == 0 { session.max_text_bytes } else { session.budget.limits().max_text_member_bytes };
    if bytes.len() as u64 > max_text {
        if session.not_analysed == counted {
            let e = binary::LimitExceeded::Size { limit: max_text, size: bytes.len() as u64 };
            session.not_analysed(rel_path, 1, e);
        }
        return out;
    }
    // One NUL byte does not make an SSH key file a binary: OpenSSH reads its
    // other lines (C34).
    let ssh_keys = || is_ssh_key_file(file_name) && material::has_ssh_key(&String::from_utf8_lossy(bytes));
    let terraform = || kms::terraform::is_source(file_name);
    let nul = utf16_text(bytes).is_none() && is_binary(bytes) && !ssh_keys() && !terraform();
    // Nor does it make a program one: interpreters and compilers take a NUL
    // in a comment. Its lines are matched, and the file is counted as not
    // read, as it may be text in an encoding AegisQ does not know.
    let nul_in_source = nul && source_language(rel_path, bytes).is_some() && !is_transport_stream(bytes);
    // Nor a JSON file. It is read without them, as UTF-16 that starts with
    // something else than an object is ASCII then, and counted as well.
    let nul_in_json = nul && matches!(ext.as_deref(), Some("json" | "jsonc" | "jsonl" | "ndjson"));
    // An archive behind a script that unpacks it (makeself, a PHP archive).
    if let Some(at) = data_behind_script(rel_path, bytes).filter(|_| !nul_in_source) {
        session.not_analysed(rel_path, 1, format_args!("{} bytes of data behind the script were not analysed", bytes.len() - at));
    }
    if nul && !nul_in_source && !nul_in_json {
        // Nor does it hide a PEM block: OpenSSL reads a private key with a
        // NUL byte after it. Without the NUL bytes, UTF-16 text that has no
        // byte-order mark is ASCII too.
        let text: Vec<u8> = bytes.iter().copied().filter(|b| *b != 0).collect();
        // An artefact its reader could not read is counted there.
        if session.recognised == recognised && has_pem_header(&text) {
            let text = String::from_utf8_lossy(&text);
            let (found, read) = pem_section(rel_path, &text, ext.as_deref(), now, session);
            if !found.is_empty() || !read {
                stats.files_scanned += usize::from(!found.is_empty());
                if !found.is_empty() {
                    *stats.by_kind.entry("pem".into()).or_default() += 1;
                }
                stats.skipped_unreadable += usize::from(!read);
                return found;
            }
        }
        // The name says that it holds a key, a certificate or a list of
        // them, in a form AegisQ does not read (PKCS#7, a request, a CRL).
        if material::is_der(bytes) || material::is_ber(bytes) || is_key_file(ext.as_deref()) {
            stats.skipped_unreadable += 1;
            session.warn(rel_path, "a key or certificate file in a format AegisQ does not read: its content was not analysed");
            return out;
        }
        stats.skipped_binary += 1;
        // Nothing else is read from it, but an artefact that its reader
        // could not read must not hide a key that OpenSSL still finds.
        return binary::elf_pe::pem_in_binary(rel_path, bytes, session);
    }
    if session.depth > 0 || session.prefixes > 0 {
        if let Err(e) = session.budget.charge_text(bytes.len() as u64) {
            session.not_analysed(rel_path, 1, e);
            return out;
        }
    }
    let text = if nul_in_json { json_text(bytes).0 } else { file_text(rel_path, bytes) };

    // A file in a format AegisQ reads that did not parse: a coverage
    // failure, counted once per file (DA-9).
    let mut unread = nul_in_source || nul_in_json;
    if nul_in_source {
        session.warn(rel_path, "source code with NUL bytes, or in an encoding AegisQ does not know: line rules only");
    }
    if nul_in_json {
        session.warn(rel_path, NUL_IN_JSON);
    }
    if let Some(f) = deps::scan_manifest(file_name, rel_path, &text) {
        if deps::is_unreadable(file_name, &text) {
            unread = true;
            session.warn(rel_path, "not a readable dependency manifest: its dependencies were not read");
        } else {
            kinds.push("manifest");
        }
        out.extend(f);
    }
    let keys = kms::scan(file_name, ext.as_deref(), rel_path, &text, session);
    unread |= keys.unread;
    if let Some(found) = keys.scanned {
        kinds.push(found.kind);
        out.extend(found.findings);
    }
    // A notebook's code cells get the rules of the kernel's language, with
    // findings at the notebook's own lines (DA-7).
    let nb = if ext.as_deref() == Some("ipynb") {
        let nb = notebook::code(&text);
        if nb.is_none() {
            unread = true;
            session.warn(rel_path, "not a readable Jupyter notebook: its code was not analysed");
        }
        nb
    } else {
        None
    };
    let code_ext: Option<String> = match &nb {
        Some(n) => n.ext.map(str::to_string),
        None => ext.clone(),
    };
    let code: &str = nb.as_ref().map_or(&*text, |n| n.text.as_str());
    let lang = code_ext.as_deref().and_then(source::Lang::from_extension);
    if let Some(l) = code_ext.as_deref().and_then(unsupported_language) {
        *stats.unsupported_languages.entry(l.into()).or_default() += 1;
    }
    if let Some(n) = nb.as_ref().filter(|n| n.ext.is_none()) {
        *stats.unsupported_languages.entry(format!("notebook kernel {}", aegisq_core::untrusted::safe_name(&n.kernel))).or_default() += 1;
    }
    let mut analysis = None;
    if let Some(lang) = lang {
        kinds.push(lang.label());
        let grammar = code_ext.as_deref().and_then(ast::Grammar::for_extension).filter(|g| g.is_enabled());
        analysis = match grammar.filter(|_| syntax && !nul_in_source && cfg!(feature = "ast")) {
            Some(g) => {
                let a = analyze(session, g, &source::without_false_comments(lang, g == ast::Grammar::Java, code));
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
        let mut scanned = source::scan_source_full(lang, rel_path, code, analysis.as_ref());
        if scanned.incomplete {
            unread = true;
            session.warn(
                rel_path,
                "not every imported name was followed on every line: there are too many, one is too long or not ASCII, or they stand for too much text",
            );
        }
        let mut selections = source::dynamic::scan(lang, rel_path, code, analysis.as_ref());
        if let Some(n) = &nb {
            for r in &mut selections {
                r.line = n.lines.get(r.line - 1).copied().unwrap_or(r.line);
            }
        }
        stats.runtime_selections.append(&mut selections);
        match &nb {
            Some(n) => {
                kinds.push("notebook");
                for f in &mut scanned.findings {
                    if let Some(l) = f.location.line {
                        f.location.line = n.lines.get(l - 1).copied().or(Some(l));
                    }
                    f.notes.push(
                        "in a Jupyter notebook: line numbers in the other notes count the code cells joined, \
                         not the notebook's lines"
                            .into(),
                    );
                }
            }
            None => {
                if let Some(x) = xref.filter(|_| session.depth == 0 && cfg!(feature = "experimental-helpers")) {
                    x.add(lang, rel_path, &mut scanned, suppress::reasons(&text));
                }
            }
        }
        out.extend(scanned.findings);
        #[cfg(test)]
        faults::at("source", rel_path);
    }
    if session.ai {
        let mut w = Vec::new();
        // A notebook's credentials are read from the file as written (its
        // outputs too), the rest from the code of its cells.
        let (ai_lang, ai_analysis) = if nb.is_some() { (None, None) } else { (lang, analysis.as_ref()) };
        // One file's text must never end the scan of all the others (U5-F1).
        match guarded_quietly(|| ai::scan_text(file_name, rel_path, &text, ai_lang, ai_analysis, &mut w)) {
            Ok(found) => session.ai_assets.extend(found),
            Err(why) => w.push(format!("{rel_path}: the AI rules failed on this file ({why}); no AI asset of it is reported")),
        }
        if let (Some(n), Some(l)) = (&nb, lang) {
            match guarded_quietly(|| ai::scan_notebook(rel_path, l, code, analysis.as_ref(), &n.lines, &mut w)) {
                Ok(found) => session.ai_assets.extend(found),
                Err(why) => w.push(format!("{rel_path}: the AI rules failed on this notebook's code ({why})")),
            }
        }
        // Every warning of the AI rules says that something was not read.
        unread |= !w.is_empty();
        session.warnings.append(&mut w);
    }
    if let Some(dialect) = protocols::dialect_for_path(rel_path, ext.as_deref()) {
        let config = protocols::read(dialect, rel_path, &text);
        kinds.extend(config.kinds);
        if let Some((n, line)) = config.unread {
            unread = true;
            session.warn(rel_path, format!("{n} setting(s) for the cryptography of TLS or SSH not analysed, the first on line {line}"));
        }
        out.extend(config.findings);
    }
    if material::has_pem_header(&text) {
        let (f, read) = pem_section(rel_path, &text, ext.as_deref(), now, session);
        unread |= !read;
        if !f.is_empty() || !is_pem_file(&text, ext.as_deref()) {
            kinds.push("pem");
        }
        out.extend(f);
    }
    let other = material::read_other_keys(rel_path, &text, now);
    if !other.findings.is_empty() {
        let private = |f: &&Finding| matches!(f.asset, AssetKind::KeyMaterial { kind: aegisq_core::KeyMaterialKind::PrivateKey, .. });
        let keys = other.findings.iter().filter(private).count();
        kinds.extend((keys > 0).then_some("private-key"));
        kinds.extend((keys < other.findings.len() && !kinds.contains(&"pem")).then_some("pem"));
        out.extend(other.findings);
    }
    if other.unread > 0 {
        unread = true;
        session.warn(
            rel_path,
            format_args!(
                "{} of {} keys and certificates not analysed: not readable, or more than AegisQ lists",
                other.unread, other.blocks
            ),
        );
    }
    if is_ssh_key_file(file_name) {
        kinds.push("ssh-keys");
        let (f, damaged) = material::read_ssh_public_keys(rel_path, &text);
        // A key or a certificate that does not decode was not read, as in a
        // PEM file (C32), nor was one of an unknown type (C33) or a signature
        // that is malformed (C34). Source code with such a name may only
        // quote a key.
        if damaged > 0 && lang.is_none() {
            unread = true;
            session.warn(rel_path, format!("{damaged} SSH public key(s) not analysed: of a type AegisQ does not know, or not readable"));
        }
        out.extend(f);
    }

    // The name says that it holds a key or a certificate, and no rule found
    // one: in base64 without a header, in hexadecimal, as raw bytes, in the
    // format of a tool AegisQ does not know. The lines of a `.pub` file were
    // read as SSH keys: one with comments or words only holds none.
    let is_material = |f: &Finding| matches!(f.asset, AssetKind::KeyMaterial { .. } | AssetKind::Certificate(_));
    if is_key_file(ext.as_deref())
        && !unread
        && !text.trim().is_empty()
        && !out.iter().any(is_material)
        && !(is_ssh_key_file(file_name) && !material::may_hold_key(&text))
    {
        unread = true;
        session.warn(rel_path, "a key or certificate file in which AegisQ found neither: its content was not analysed");
    }
    if !kinds.is_empty() {
        stats.files_scanned += 1;
        for k in kinds {
            *stats.by_kind.entry(k.into()).or_default() += 1;
        }
    } else if !unread
        && session.not_analysed == counted
        && !code_ext.as_deref().is_some_and(|e| unsupported_language(e).is_some())
        && nb.is_none()
    {
        stats.not_recognised += 1;
    }
    if unread {
        stats.skipped_unreadable += 1;
    }
    #[cfg(test)]
    faults::at("end", rel_path);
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
    scan_inner(root, opts, false).map(|(result, _, _)| result)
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
    let (mut result, mut assets, user_configs_read) = scan_inner(root, opts, true)?;
    if let Some(home) = &opts.ai_user_home {
        let mut w = Vec::new();
        match guarded_quietly(|| ai::user_configs::scan(home, ai::user_configs::Os::current(), &user_configs_read, &mut w)) {
            Ok(found) => assets.extend(found),
            Err(why) => w.push(format!("the per-user MCP configurations could not be read ({why})")),
        }
        // Each is a file that was not read, or not in full.
        result.stats.skipped_unreadable += w.len();
        result.warnings.extend(safe_warnings(w));
    }
    ai::callsite::apply_gateway_hosts(&mut assets, &opts.ai_gateway_hosts);
    aegisq_core::ai::assign_fingerprints(&mut assets);
    Ok((result, assets))
}

/// The result, the AI assets, and which of the per-user MCP configurations
/// ([`ai::user_configs`]) the walk has read, by canonical path.
type Scanned = (ScanResult, Vec<aegisq_core::AiAsset>, Vec<PathBuf>);

fn scan_inner(root: &Path, opts: &ScanOptions, ai: bool) -> Result<Scanned, ScanError> {
    if !root.exists() {
        return Err(ScanError::NoSuchRoot(root.display().to_string()));
    }
    let excludes = build_excludes(&opts.exclude)?;
    let mut exports = resolve_kms_exports(&opts.kms_exports)?;
    let mut stats = ScanStats::default();
    let mut findings = Vec::new();
    let mut warnings = Vec::new();
    let mut session = binary::Session::for_scan(opts);
    session.honor_suppressions = opts.honor_suppressions;
    session.include_tfstate = opts.include_tfstate;
    session.max_text_bytes = opts.max_file_bytes;
    session.ai = ai;
    let mut ai_assets = Vec::new();
    let user_configs = match &opts.ai_user_home {
        Some(home) if ai => ai::user_configs::locations(home, ai::user_configs::Os::current()),
        _ => Vec::new(),
    };
    let mut user_configs_read = Vec::new();
    let mut xref = source::CrossFile::default();
    // For a single file, report paths relative to its directory.
    let base = if root.is_file() { root.parent().unwrap_or(root).to_path_buf() } else { root.to_path_buf() };

    // The walk goes by directory handle, so a directory swapped for a link
    // while the scan runs is refused, never followed (AQ-08, [`walk`]).
    let descend = |name: &std::ffi::OsStr| {
        let name = name.to_string_lossy();
        opts.include_default_excluded || !DEFAULT_EXCLUDED_DIRS.contains(&name.as_ref())
    };
    walk::walk(root, &descend, &mut |visit| {
        let entry = match visit {
            walk::Visit::File(f) => f,
            walk::Visit::Error(e) => {
                stats.skipped_unlistable_dirs += 1;
                warnings.push(format!("walk error: {e}"));
                return;
            }
            walk::Visit::Pruned(p) => {
                stats.skipped_directories_total += 1;
                let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                if !METADATA_DIRS.contains(&name.as_str()) {
                    // A directory an --exclude pattern covers is out of the
                    // declared scope; one pruned by default is not.
                    let rel = relative(&base, &p);
                    if excludes.is_match(&rel) || excludes.is_match(format!("{rel}/x")) {
                        stats.skipped_excluded_directories += 1;
                    } else {
                        stats.skipped_code_directories += 1;
                    }
                }
                if stats.skipped_directories.len() < MAX_LISTED_DIRS {
                    stats.skipped_directories.push(relative(&base, &p));
                }
                return;
            }
            walk::Visit::Special => {
                stats.skipped_links_and_special += 1;
                return;
            }
        };
        let rel = relative(&base, &entry.path);
        // A named KMS export is read through its allow-list only, even
        // when an exclude pattern matches it. A named file that turns out
        // not to be an export gets the ordinary rules below, so naming a
        // file never hides what the scan would otherwise report in it.
        stats.files_seen += 1;
        // A fault in any step costs this file only. The steps that follow
        // the analysis have a guard of their own, to keep what it found.
        guarded_file(&rel, &mut stats, &mut session, |stats, session| {
            #[cfg(test)]
            faults::at("open", &rel);
            if take_kms_export(&mut exports, &entry.path) {
                let read =
                    guarded_file(&rel, stats, session, |stats, session| read_kms_export(&entry.path, &rel, opts, stats, session)).flatten();
                if let Some(found) = read {
                    session.report(&rel, &mut findings, found);
                    warnings.append(&mut session.warnings);
                    return;
                }
                warnings.append(&mut session.warnings);
            }
            if excludes.is_match(&rel) {
                stats.skipped_excluded += 1;
                return;
            }
            // Type and size come from the open handle, and the read goes through
            // it, so a file swapped after the walk listed it (for a link, a FIFO
            // or something larger) is not read past the cap (AQ-08). The scan
            // root itself may be a link the user named.
            let (file, meta) = match entry.open() {
                Ok(x) => x,
                Err(e) => {
                    stats.skipped_unreadable += 1;
                    warnings.push(format!("{rel}: {e}"));
                    return;
                }
            };
            let mut bytes = Vec::new();
            let cap = if meta.len() <= opts.max_file_bytes {
                opts.max_file_bytes
            } else if reads_large_artefact(&file, meta.len(), &session.budget, &mut bytes) {
                session.budget.limits().max_artefact_bytes
            } else {
                stats.skipped_too_large += 1;
                return;
            };
            let read = fsread::read_rest(&file, cap, &mut bytes);
            drop(file);
            match read {
                Ok(false) => {
                    stats.skipped_too_large += 1;
                    warnings.push(format!("{rel}: grew past {cap} bytes while it was read; not scanned"));
                }
                Err(e) => {
                    stats.skipped_unreadable += 1;
                    warnings.push(format!("{rel}: {e}"));
                }
                Ok(true) => {
                    if let Some(p) =
                        user_configs.iter().find(|p| p.file_name() == entry.path.file_name()).and(std::fs::canonicalize(&entry.path).ok())
                    {
                        if user_configs.contains(&p) {
                            user_configs_read.push(p);
                        }
                    }
                    let fallbacks = stats.syntax_fallbacks;
                    let handled = session.handled;
                    let mut found =
                        guarded_file(&rel, stats, session, |stats, session| scan_bytes_xref(&rel, &bytes, stats, session, Some(&mut xref)))
                            .unwrap_or_default();
                    if stats.syntax_fallbacks > fallbacks {
                        warnings.push(format!("{rel}: syntax analysis failed or exceeded its time budget; line rules only"));
                    }
                    warnings.append(&mut session.warnings);
                    // An artefact's own bytes carry no `aegisq:ignore` comments:
                    // its module applies them to each text member it scans.
                    if opts.honor_suppressions && !found.is_empty() && session.handled == handled {
                        let applied = guarded_file(&rel, stats, session, |stats, _| {
                            stats.suppressed += suppress::apply(&file_text(&rel, &bytes), &mut found);
                            #[cfg(test)]
                            faults::at("suppress", &rel);
                        });
                        if applied.is_none() {
                            found.iter_mut().for_each(|f| f.suppressed = None);
                        }
                    }
                    guarded_file(&rel, stats, session, |_, session| {
                        #[cfg(test)]
                        faults::at("report", &rel);
                        session.report(&rel, &mut findings, found);
                    });
                    let mut assets = std::mem::take(&mut session.ai_assets);
                    if opts.honor_suppressions && !assets.is_empty() && session.handled == handled {
                        suppress::apply_ai(&file_text(&rel, &bytes), &mut assets);
                    }
                    session.report(&rel, &mut ai_assets, assets);
                    warnings.append(&mut session.warnings);
                }
            }
        });
        warnings.append(&mut session.warnings);
    });
    read_kms_exports(exports.iter().filter(|x| !x.done), opts, &mut stats, &mut session, &mut findings, &mut warnings);
    // Helpers called from other files (DA step 5b, `source::helpers`,
    // `experimental-helpers` only), once every file has been read.
    let across = guarded_file("helpers called across files", &mut stats, &mut session, |_, _| {
        #[cfg(test)]
        faults::at("follow", "");
        clock::unlimited(|| xref.follow(&findings, opts.honor_suppressions))
    })
    .unwrap_or_default();
    stats.suppressed += across.iter().filter(|f| f.suppressed.is_some()).count();
    session.report("helpers called across files", &mut findings, across);
    warnings.append(&mut session.warnings);
    stats.artefact_parts_not_analysed += session.not_analysed;

    Ok((ScanResult { root: root.to_path_buf(), findings, stats, warnings: safe_warnings(warnings) }, ai_assets, user_configs_read))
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
    let mut session = binary::Session::for_scan(opts);
    read_kms_exports(exports.iter(), opts, &mut stats, &mut session, &mut findings, &mut warnings);
    stats.artefact_parts_not_analysed += session.not_analysed;
    Ok(ScanResult { root, findings, stats, warnings: safe_warnings(warnings) })
}

/// Warnings quote file names and parser messages, and those quote files.
fn safe_warnings(warnings: Vec<String>) -> Vec<String> {
    warnings.iter().map(|w| aegisq_core::untrusted::safe_warning(w)).collect()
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
        let read =
            guarded_file(&x.display, stats, session, |stats, session| read_kms_export(&x.canonical, &x.display, opts, stats, session));
        let found = read.flatten().unwrap_or_default();
        session.report(&x.display, findings, found);
        warnings.append(&mut session.warnings);
    }
}

/// Read one named export, within the text size cap, through
/// [`kms::cli_json::scan_export`] and the rules for JSON Web Keys. `None`: the file was read but is not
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
            stats.skipped_unreadable += 1;
            session.warn(rel, e);
            return Some(Vec::new());
        }
    };
    let Some(bytes) = bytes else {
        stats.skipped_too_large += 1;
        session.warn(rel, format_args!("KMS export larger than {} bytes; not read", opts.max_file_bytes));
        return Some(Vec::new());
    };
    #[cfg(test)]
    faults::at("kms", rel);
    let export = kms::cli_json::scan_export(rel, &bytes, session);
    // The user named it as an export: what was not read as one counts (DA-9).
    if export.unread {
        stats.skipped_unreadable += 1;
    }
    export.scanned.map(|mut found| {
        stats.files_scanned += 1;
        *stats.by_kind.entry(found.kind.into()).or_default() += 1;
        // A private key in it is reported as in a file that nobody named.
        let keys = material::read_other_keys(rel, &json_text(&bytes).0, opts.now);
        if keys.unread > 0 && !export.unread {
            stats.skipped_unreadable += 1;
            session.warn(rel, "a KMS export with keys that were not analysed, or more than AegisQ lists");
        }
        found.findings.extend(keys.findings);
        found.findings
    })
}

/// Whether a file over the text size cap is still read: an artefact whose
/// module reads large files ([`binary::ArtefactKind::reads_large_files`]),
/// within [`binary::Limits::max_artefact_bytes`]. Its first bytes are read to
/// tell, into `head`, where the rest of the read continues; and its last ones,
/// where the readers of a zip archive look for it whatever comes first.
fn reads_large_artefact(file: &std::fs::File, len: u64, budget: &binary::Budget, head: &mut Vec<u8>) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    if !binary::ArtefactKind::any_reads_large_files() || budget.check_artefact(len).is_err() {
        return false;
    }
    if file.take(binary::SNIFF_BYTES as u64).read_to_end(head).is_err() {
        return false;
    }
    if let Some(kind) = binary::sniff(head) {
        return kind.reads_large_files();
    }
    let ends_as_zip = || -> std::io::Result<bool> {
        let mut file = file;
        let mut tail = Vec::new();
        file.seek(SeekFrom::Start(len.saturating_sub(binary::archive::TAIL as u64)))?;
        file.take(binary::archive::TAIL as u64).read_to_end(&mut tail)?;
        file.seek(SeekFrom::Start(head.len() as u64))?;
        Ok(binary::archive::may_end_as_zip(&tail))
    };
    binary::ArtefactKind::Zip.reads_large_files() && ends_as_zip().unwrap_or(false)
}

/// The syntax analysis of `code`, in the parser process of the scan if it has
/// one.
fn analyze(session: &mut binary::Session, g: ast::Grammar, code: &str) -> Option<ast::Analysis> {
    #[cfg(feature = "ast")]
    if let Some(parser) = &mut session.parser {
        return parser.analyze(g, code);
    }
    let _ = session;
    analyze_guarded(|| ast::analyze(g, code))
}

/// Run syntax analysis so that a panic in AegisQ's own analysis code (a bug)
/// falls back to line rules for that file instead of ending the scan. It
/// cannot catch an abort inside tree-sitter's C code: for that `aegisq` parses
/// in a process of its own ([`ast::process`], THREAT_MODEL T5b).
fn analyze_guarded(f: impl FnOnce() -> Option<ast::Analysis>) -> Option<ast::Analysis> {
    guarded_quietly(f).ok().flatten()
}

thread_local! {
    /// Set while [`guarded_quietly`] runs on this thread.
    static QUIET: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Set while [`with_panics`] runs on this thread.
    static THROUGH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Run `f` without the guards in it, for the fuzz targets: a panic that is
/// caught is one that they do not find.
pub(crate) fn with_panics<T>(f: impl FnOnce() -> T) -> T {
    let before = THROUGH.with(|t| t.replace(true));
    let result = f();
    THROUGH.with(|t| t.set(before));
    result
}

/// Why [`guarded_quietly`] has no result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    Panic,
    /// The time of the file was up.
    Time,
}

impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Fault::Panic => "a fault in AegisQ",
            Fault::Time => "it took too long",
        })
    }
}

/// The time that a file has, or what is left of it for a step in the reading
/// of one.
fn time_left() -> std::time::Duration {
    clock::left().map_or(file_time(), |left| left.min(file_time()))
}

/// [`guarded_quietly_for`] that time.
fn guarded_quietly<T>(f: impl FnOnce() -> T) -> Result<T, Fault> {
    guarded_quietly_for(time_left(), f)
}

/// The result of `f`, if it neither panicked nor took longer than `time`. A panic message can quote
/// the text that was read (a string cut inside a character does), and the AI
/// rules read keys and prompts, so the message is not printed either: the
/// caller reports the failure in its own words. Panics anywhere else keep the
/// hook the program had.
fn guarded_quietly_for<T>(time: std::time::Duration, f: impl FnOnce() -> T) -> Result<T, Fault> {
    if THROUGH.with(std::cell::Cell::get) {
        return Ok(f());
    }
    static HOOK: std::sync::Once = std::sync::Once::new();
    HOOK.call_once(|| {
        let before = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if !QUIET.with(std::cell::Cell::get) {
                before(info);
            }
        }));
    });
    // One guard can be inside another.
    let quiet = QUIET.with(|q| q.replace(true));
    let result = clock::limited(time, f).map_err(|why| if why.is::<clock::TimeUp>() { Fault::Time } else { Fault::Panic });
    QUIET.with(|q| q.set(quiet));
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `f` can finish within `limit`. What counts is the time that this thread
    /// computes, where the system says it (Linux), so that other work on the
    /// machine does not count as that of `f`. That work can still slow it down,
    /// never speed it up: a run that takes longer is repeated, twice at most.
    pub(crate) fn finishes_within(limit: std::time::Duration, what: &str, f: impl Fn()) {
        let computed = || {
            let stat = std::fs::read_to_string("/proc/thread-self/schedstat").ok()?;
            stat.split(' ').next()?.parse().ok().map(std::time::Duration::from_nanos)
        };
        let mut took = Vec::new();
        while took.len() < 3 {
            let (started, before) = (std::time::Instant::now(), computed());
            f();
            let wall = started.elapsed();
            took.push(before.zip(computed()).map_or(wall, |(before, after)| after.saturating_sub(before)));
            if took.last() < Some(&limit) {
                return;
            }
        }
        panic!("{what}: {took:?}");
    }

    /// The control: what computes for longer fails, and what only waits does not
    /// on Linux.
    #[test]
    fn a_run_that_takes_too_long_is_seen() {
        let ms = std::time::Duration::from_millis;
        let busy = |time| {
            move || {
                let started = std::time::Instant::now();
                while started.elapsed() < time {
                    std::hint::black_box(started);
                }
            }
        };
        finishes_within(ms(2000), "short", busy(ms(20)));
        assert!(std::panic::catch_unwind(|| finishes_within(ms(20), "long", busy(ms(300)))).is_err());
        if cfg!(target_os = "linux") {
            finishes_within(ms(50), "waits", || std::thread::sleep(ms(200)));
        }
    }

    /// U5-F1: a fault in the AI rules costs one file, and is counted.
    #[test]
    fn u5_f1_a_panic_is_caught_and_the_next_call_works() {
        assert_eq!(guarded_quietly(|| 1), Ok(1));
        let text = String::from("k\u{e9}y");
        assert_eq!(guarded_quietly(|| text[..2].len()), Err(Fault::Panic));
        assert!(!QUIET.with(std::cell::Cell::get));
        assert_eq!(guarded_quietly(|| 2), Ok(2));
    }

    /// One file of a scan of `a.py`, `b.py`, `c.zip` (with `m.py` and `n.py`)
    /// fails at `place`.
    fn scan_with_fault(place: &'static str, file: &str) -> ScanResult {
        let py = "import hashlib\nhashlib.md5(x)  # aegisq:ignore cache\nhashlib.sha1(x)\nhashlib.new(name)\n";
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.py"), py).unwrap();
        std::fs::write(dir.path().join("b.py"), py).unwrap();
        std::fs::write(
            dir.path().join("c.zip"),
            crate::binary::archive::tests::zip_of(&[("m.py", py.as_bytes(), false), ("n.py", py.as_bytes(), false)]),
        )
        .unwrap();
        faults::set(place, file);
        let r = scan(dir.path(), &ScanOptions::default()).unwrap();
        faults::set("nowhere", "");
        r
    }

    /// Cause 2 of the review: a fault in AegisQ costs the file that it is met
    /// in, wherever in its analysis, and never makes it look complete.
    #[test]
    fn a_fault_costs_one_file_and_is_counted() {
        let of = |r: &ScanResult, path: &str| r.findings.iter().filter(|f| f.location.path == path).count();
        let whole = scan_with_fault("nowhere", "");
        assert_eq!((of(&whole, "a.py"), of(&whole, "b.py"), of(&whole, "c.zip!m.py"), of(&whole, "c.zip!n.py")), (2, 2, 2, 2));
        assert!(whole.stats.coverage_gaps().iter().all(|g| g.class != GapClass::Failure), "{:?}", whole.stats.coverage_gaps());
        assert_eq!((whole.stats.suppressed, whole.stats.runtime_selections.len()), (4, 4));
        for (place, file, left) in [
            ("open", "a.py", 0),
            ("start", "a.py", 0),
            ("source", "a.py", 0),
            ("end", "a.py", 0),
            ("report", "a.py", 0),
            ("suppress", "a.py", 2),
            ("start", "c.zip!m.py", 0),
            ("source", "c.zip!m.py", 0),
            ("end", "c.zip!m.py", 0),
            ("member", "c.zip!m.py", 0),
        ] {
            let r = scan_with_fault(place, file);
            for path in ["a.py", "b.py", "c.zip!m.py", "c.zip!n.py"] {
                assert_eq!(of(&r, path), if path == file { left } else { 2 }, "{place} {file}: {path}");
            }
            let failures: usize = r.stats.coverage_gaps().iter().filter(|g| g.class == GapClass::Failure).map(|g| g.count).sum();
            assert_eq!(failures, 1, "{place} {file}: {:?}", r.stats.coverage_gaps());
            assert_eq!(r.warnings, [format!("{file}: {FAULT}")], "{place}");
            assert!(!format!("{r:?}").contains("SECRET-CONTENT"));
            assert_eq!(r.stats.files_seen, 3);
            // The file whose findings were lost on the way to the report was
            // analysed; of the others nothing is counted.
            let selections = if matches!(place, "report" | "suppress") { 4 } else { 3 };
            assert_eq!(r.stats.runtime_selections.len(), selections, "{place} {file}");
        }
        // All that the archive holds is in the file that fails.
        let r = scan_with_fault("end", "c.zip");
        assert_eq!(of(&r, "a.py"), 2);
        let r = scan_with_fault("follow", "");
        assert_eq!((r.findings.len(), r.stats.skipped_unreadable), (8, 1));
    }

    /// A reader that does not end costs one file as well, and the archive
    /// around it goes on.
    #[test]
    fn a_file_that_takes_too_long_is_given_up_and_counted() {
        faults::set_time(Some(std::time::Duration::from_secs(3)));
        let of = |r: &ScanResult, path: &str| r.findings.iter().filter(|f| f.location.path == path).count();
        for (place, file) in [("source", "a.py"), ("source", "c.zip!m.py")] {
            let r = scan_with_fault(place, file);
            for path in ["a.py", "b.py", "c.zip!m.py", "c.zip!n.py"] {
                assert_eq!(of(&r, path), if path == file { 0 } else { 2 }, "{place} {file}: {path}");
            }
            assert_eq!(r.warnings, [format!("{file}: {TOO_LONG}")]);
            let failures: usize = r.stats.coverage_gaps().iter().filter(|g| g.class == GapClass::Failure).map(|g| g.count).sum();
            assert_eq!(failures, 1);
        }
        faults::set_time(None);
    }

    /// Many members that each stay below the time of a file do not hold the
    /// scan: when the time of the archive is up, the rest is counted, and the
    /// file after it is read as ever.
    #[test]
    fn the_members_of_an_archive_share_its_time() {
        let zip_of = |files: &[(&str, &[u8])]| {
            crate::binary::archive::tests::zip_of(&files.iter().map(|(n, b)| (*n, *b, false)).collect::<Vec<_>>())
        };
        let py = b"import hashlib\nhashlib.md5(x)\n";
        let inner = zip_of(&[("o.py", py), ("slow.py", py), ("p.py", py)]);
        let dir = tempfile::tempdir().unwrap();
        for (name, bytes) in [
            ("a.zip", zip_of(&[("m.py", py), ("in.zip", &inner), ("n.py", py)])),
            ("b.py", py.to_vec()),
            ("c.zip", zip_of(&[("q.py", py)])),
        ] {
            std::fs::write(dir.path().join(name), bytes).unwrap();
        }
        faults::set_time(Some(std::time::Duration::from_secs(600)));
        faults::set_artefact_time(Some(std::time::Duration::from_secs(3)));
        faults::set("source", "slow.py");
        let r = scan(dir.path(), &ScanOptions::default()).unwrap();
        faults::set("nowhere", "");
        faults::set_artefact_time(None);
        faults::set_time(None);
        let found: Vec<&str> = r.findings.iter().map(|f| f.location.path.as_str()).collect();
        assert_eq!(found, ["a.zip!m.py", "a.zip!in.zip!o.py", "b.py", "c.zip!q.py"]);
        // `slow.py` was stopped, `p.py` and `n.py` were not begun.
        assert_eq!(r.warnings, [format!("a.zip!in.zip!slow.py: {TOO_LONG}"), format!("a.zip!in.zip!p.py: {ARCHIVE_TOO_LONG}")]);
        assert_eq!(r.stats.skipped_unreadable, 3);
        assert!(r.stats.coverage_gaps().iter().any(|g| g.class == GapClass::Failure));
    }

    #[test]
    fn a_fault_in_a_named_export_is_counted_and_the_file_gets_the_other_rules() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.json");
        std::fs::write(&path, "{\"KeyMetadata\": {\"KeySpec\": \"RSA_2048\", \"KeyUsage\": \"SIGN_VERIFY\"}}").unwrap();
        faults::set("kms", "keys.json");
        let opts = ScanOptions { kms_exports: vec![path], ..Default::default() };
        for r in [scan_kms_exports(&opts).unwrap(), scan(dir.path(), &opts).unwrap()] {
            assert_eq!(r.stats.skipped_unreadable, 1, "{:?}", r.warnings);
            assert!(r.warnings[0].ends_with(FAULT), "{:?}", r.warnings);
        }
        faults::set("nowhere", "");
    }

    /// A guard inside another leaves the outer one quiet, and the fuzz targets
    /// see what the guards would catch.
    #[test]
    fn guards_can_be_in_each_other_and_taken_away() {
        guarded_quietly(|| {
            assert_eq!(guarded_quietly(|| panic!("in")), Err::<(), _>(Fault::Panic));
            assert!(QUIET.with(std::cell::Cell::get));
        })
        .unwrap();
        assert!(!QUIET.with(std::cell::Cell::get));
        let seen = std::panic::catch_unwind(|| with_panics(|| guarded_quietly(|| panic!("on purpose"))));
        THROUGH.with(|t| t.set(false));
        assert!(seen.is_err());
    }

    /// U2X-2, LEAD-1: the byte-order mark is no part of the first line, and
    /// text in UTF-32 is read.
    #[test]
    fn a_byte_order_mark_hides_nothing() {
        let kotlin = "import java.security.MessageDigest as M\nval d = M.getInstance(\"MD5\")\n";
        let csharp = "using H = System.Security.Cryptography.MD5;\nclass A { void F() { H.Create(); } }\n";
        for (name, text) in [
            ("a.py", "from hashlib import md5\nmd5(x)\n"),
            ("a.kt", kotlin),
            ("a.cs", csharp),
            ("a.go", "\u{c}import m \"crypto/md5\"\nvar h = m.New()\n"),
        ] {
            let marked = format!("\u{feff}{text}");
            let utf16: Vec<u8> = marked.encode_utf16().flat_map(u16::to_le_bytes).collect();
            let utf32: Vec<u8> = marked.chars().flat_map(|c| u32::from(c).to_le_bytes()).collect();
            let utf32_be: Vec<u8> = marked.chars().flat_map(|c| u32::from(c).to_be_bytes()).collect();
            for bytes in [text.as_bytes(), marked.as_bytes(), &utf16, &utf32, &utf32_be] {
                for syntax in [false, true] {
                    let mut stats = ScanStats::default();
                    let found = scan_bytes_with(name, bytes, OffsetDateTime::UNIX_EPOCH, syntax, &mut stats);
                    let names: Vec<String> = found.iter().map(|f| f.name().to_string()).collect();
                    assert!(!names.is_empty() && names.iter().all(|n| n == "MD5"), "{name} {syntax} {:?}: {names:?}", &bytes[..4]);
                    assert_eq!(stats.skipped_unreadable, 0);
                }
            }
        }
    }

    const RSA_1024_PY: &str =
        "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n";

    fn write(root: &Path, rel: &str, text: &str) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    /// DA-1: code in a language without rules is counted by language and
    /// makes the scan incomplete; it was dropped without a trace before.
    #[test]
    fn da_1_files_in_languages_without_rules_make_the_scan_incomplete() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "x.swift", "import CryptoKit\nlet k = P256.Signing.PrivateKey()\n");
        write(d.path(), "m.ex", ":crypto.generate_key(:rsa, {1024, 65537})\n");
        write(d.path(), "deploy.sh", "openssl genrsa -out k.pem 1024\n");
        let r = scan(d.path(), &ScanOptions::default()).unwrap();
        assert!(r.findings.is_empty());
        let s = &r.stats;
        assert_eq!((s.files_seen, s.files_scanned, s.not_recognised), (3, 0, 0));
        let langs: Vec<(&str, usize)> = s.unsupported_languages.iter().map(|(l, n)| (l.as_str(), *n)).collect();
        assert_eq!(langs, [("elixir", 1), ("shell", 1), ("swift", 1)]);
        assert_eq!(
            s.incomplete_because(),
            [
                "3 files in languages AegisQ has no rules for (elixir 1, shell 1, swift 1)",
                // DA-7: and nothing at all was analysed.
                "no file was analysed (3 seen): a scan that read nothing is not evidence about anything",
            ]
        );
    }

    /// DA-2: dependency and build directories that are not entered are
    /// listed and make the scan incomplete; version-control metadata does
    /// not. With `include_default_excluded` they are scanned and the scan is
    /// complete.
    #[test]
    fn da_2_directories_not_entered_are_listed_and_dependency_ones_make_the_scan_incomplete() {
        let d = tempfile::tempdir().unwrap();
        for dir in ["src", "node_modules/lib", "vendor", ".git", ".hidden"] {
            write(d.path(), &format!("{dir}/k.py"), RSA_1024_PY);
        }
        let r = scan(d.path(), &ScanOptions::default()).unwrap();
        let mut paths: Vec<&str> = r.findings.iter().map(|f| f.location.path.as_str()).collect();
        paths.sort();
        assert_eq!(paths, [".hidden/k.py", "src/k.py"]);
        let s = &r.stats;
        assert_eq!(s.skipped_directories, [".git", "node_modules", "vendor"]);
        assert_eq!((s.skipped_directories_total, s.skipped_code_directories), (3, 2));
        assert_eq!(s.incomplete_because().len(), 1, "{:?}", s.incomplete_because());
        assert!(s.incomplete_because()[0].starts_with("2 dependency or build directories were not entered"));
        let declared: Vec<_> = s.coverage_gaps().into_iter().filter(|g| g.class == GapClass::ScopeExclusion).map(|g| g.detail).collect();
        assert_eq!(declared, ["1 version-control or tool-cache directory: not entered"]);

        let all = ScanOptions { include_default_excluded: true, ..Default::default() };
        let r = scan(d.path(), &all).unwrap();
        assert_eq!(r.findings.len(), 5);
        assert!(r.stats.incomplete_because().is_empty(), "{:?}", r.stats.incomplete_because());

        // Only metadata left out: complete.
        let m = tempfile::tempdir().unwrap();
        write(m.path(), "src/k.py", RSA_1024_PY);
        write(m.path(), ".git/config", "[core]\n");
        let r = scan(m.path(), &ScanOptions::default()).unwrap();
        assert!(r.stats.incomplete_because().is_empty());
        assert_eq!(r.stats.skipped_directories, [".git"]);
    }

    /// Every file the walk meets is accounted for by exactly one outcome
    /// when no file is both scanned and in a language without rules.
    #[test]
    fn languages_with_rules_names_every_language_with_rules() {
        for ext in ["py", "java", "kt", "go", "js", "ts", "rs", "c", "cpp", "cs", "sol", "rb", "php"] {
            let lang = source::Lang::from_extension(ext).unwrap();
            assert!(LANGUAGES_WITH_RULES.contains(&lang.label()), "{ext}");
        }
    }

    #[test]
    fn an_excluded_dependency_directory_is_declared_scope_not_a_failure() {
        let dir = tempfile::tempdir().unwrap();
        for d in ["node_modules/k", "vendor", "src"] {
            std::fs::create_dir_all(dir.path().join(d)).unwrap();
        }
        std::fs::write(dir.path().join("src/a.py"), "import hashlib\n").unwrap();
        std::fs::write(dir.path().join("plan.tfstate"), "{}").unwrap();
        let opts = ScanOptions { exclude: vec!["node_modules/**".into()], ..Default::default() };
        let s = scan(dir.path(), &opts).unwrap().stats;
        assert_eq!((s.skipped_code_directories, s.skipped_excluded_directories, s.skipped_tfstate), (1, 1, 1));
        let gaps = s.coverage_gaps();
        let kinds: Vec<_> = gaps.iter().map(|g| (g.class, g.kind)).collect();
        assert_eq!(
            kinds,
            [
                (GapClass::Failure, "dependency-directory"),
                (GapClass::ScopeExclusion, "excluded-directory"),
                (GapClass::ScopeExclusion, "terraform-state"),
            ]
        );
        assert!(gaps.iter().all(|g| (g.class == GapClass::ScopeExclusion) == g.declared_by.is_some()));
        // Excluding the other one too leaves a scan complete for its declared scope.
        let opts = ScanOptions { exclude: vec!["node_modules".into(), "vendor/**".into()], ..Default::default() };
        let s = scan(dir.path(), &opts).unwrap().stats;
        assert!(s.incomplete_because().is_empty(), "{:?}", s.coverage_gaps());
        assert_eq!(s.skipped_excluded_directories, 2);
    }

    #[test]
    fn every_file_seen_is_accounted_for() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "a.py", RSA_1024_PY);
        write(d.path(), "README.md", "nothing here\n");
        write(d.path(), "x.swift", "let a = 1\n");
        write(d.path(), "skip/me.py", RSA_1024_PY);
        std::fs::write(d.path().join("blob.bin"), [0u8, 1, 2, 0, 3]).unwrap();
        std::fs::write(d.path().join("big.py"), "#".repeat(64)).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(d.path().join("a.py"), d.path().join("link.py")).unwrap();
        let opts = ScanOptions { exclude: vec!["skip/**".into()], max_file_bytes: 32, ..Default::default() };
        let r = scan(d.path(), &opts).unwrap();
        let s = &r.stats;
        let unsupported: usize = s.unsupported_languages.values().sum();
        assert_eq!(
            s.files_seen,
            s.files_scanned
                + s.skipped_binary
                + s.skipped_excluded
                + s.skipped_too_large
                + s.skipped_unreadable
                + s.not_recognised
                + unsupported,
            "{s:?}"
        );
        assert_eq!((s.files_scanned, s.skipped_binary, s.skipped_excluded, s.skipped_too_large), (0, 1, 1, 2), "{s:?}");
        assert_eq!((s.not_recognised, unsupported), (1, 1));
        #[cfg(unix)]
        assert_eq!(s.skipped_links_and_special, 1);
    }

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

    /// DA step 5b: a helper defined in one file and imported by another is
    /// reported at the call, only with `experimental-helpers`, and an
    /// `aegisq:ignore` on the call suppresses the call's finding.
    #[test]
    fn helpers_are_followed_across_files_only_with_the_feature() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "pkg/util.py", "import hashlib\ndef digest(x):\n    return hashlib.md5(x)\n");
        write(d.path(), "app.py", "from pkg.util import digest\na = digest(b'1')\nb = digest(b'2')  # aegisq:ignore cache key\n");
        let r = scan(d.path(), &ScanOptions::default()).unwrap();
        let mut at: Vec<(&str, Option<usize>, bool)> =
            r.findings.iter().map(|f| (f.location.path.as_str(), f.location.line, f.suppressed.is_some())).collect();
        at.sort();
        if cfg!(all(feature = "ast", feature = "experimental-helpers")) {
            assert_eq!(at, [("app.py", Some(2), false), ("app.py", Some(3), true), ("pkg/util.py", Some(3), false)]);
            assert_eq!(r.stats.suppressed, 1);
        } else {
            assert_eq!(at, [("pkg/util.py", Some(3), false)]);
        }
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
            // Bare headers that their modules cannot read: a skipped binary
            // file, searched for PEM headers only (the zip sample has one).
            let found: Vec<&str> = found.iter().map(|f| f.detector.as_str()).collect();
            assert_eq!(found, if name == "app.jar" { vec!["pem.private-key"] } else { vec![] }, "{name}");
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
        assert_eq!(found, [("app.jar", "pem.private-key"), ("key.json", "kms-cli.aws"), ("main.tf", "terraform.aws_kms_key")]);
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

    /// U2-F6: a file whose first bytes look like an artefact is read past
    /// the text size cap. If it is none, it is not scanned as text of that
    /// size, and counted.
    #[test]
    fn a_text_file_that_begins_like_an_artefact_keeps_the_text_cap() {
        let py = "k = RSA.generate(1024)\n";
        let tar = format!("#{}ustar\n{py}", " ".repeat(256));
        for (name, head) in [("tar.py", tar.as_str()), ("elf.py", "\u{7f}ELF\n"), ("zip.py", "PK\u{3}\u{4}\n")] {
            let dir = tempfile::tempdir().unwrap();
            write(dir.path(), name, &format!("{head}{}", py.repeat(100)));
            let r = scan(dir.path(), &ScanOptions { max_file_bytes: 1024, ..Default::default() }).unwrap();
            assert_eq!((r.stats.artefact_parts_not_analysed > 0, r.findings.len(), r.stats.syntax_analysed), (true, 0, 0), "{name}");
            assert!(!r.warnings.is_empty() && !r.stats.incomplete_because().is_empty(), "{name}: {:?}", r.warnings);
            // Within the cap it is source code like any other.
            let r = scan(dir.path(), &ScanOptions::default()).unwrap();
            assert!(r.findings.len() >= 100 && r.stats.skipped_too_large == 0, "{name}: {:?}", r.stats);
        }
    }

    /// U2-F11: findings and `aegisq:ignore` comments count lines alike, also
    /// where a lone carriage return ends one.
    #[test]
    fn suppressions_follow_the_lines_of_the_language() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "a.py", "x = 1 # a\rhashlib.md5(b) # aegisq:ignore known\rhashlib.sha1(b)\r");
        let r = scan(dir.path(), &ScanOptions::default()).unwrap();
        let got: Vec<(Option<usize>, bool)> = r.findings.iter().map(|f| (f.location.line, f.suppressed.is_some())).collect();
        assert_eq!(got, [(Some(2), true), (Some(3), false)]);
        // Not a line end to sshd: the setting is part of the comment.
        write(dir.path(), "a.py", "");
        write(dir.path(), "sshd_config", "# note\rCiphers aes256-gcm@openssh.com\n");
        let r = scan(dir.path(), &ScanOptions::default()).unwrap();
        assert!(r.findings.is_empty(), "{:?}", r.findings);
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

    /// DA-6: content inside an archive that is not analysed makes the scan
    /// incomplete as it would on disk: a member over the text cap, a member
    /// in a language without rules (also nested one archive deeper), and an
    /// encrypted member. Before, each left at most a warning, and the scan
    /// read as complete.
    #[test]
    fn da_6_content_not_analysed_inside_archives_makes_the_scan_incomplete() {
        use binary::archive::tests::zip_of;
        use binary::oci::tests::{tar_of, E};
        let opts = ScanOptions { limits: binary::Limits { max_text_member_bytes: 1024, ..Default::default() }, ..Default::default() };
        let scan_one = |name: &str, bytes: &[u8]| {
            let d = tempfile::tempdir().unwrap();
            std::fs::write(d.path().join(name), bytes).unwrap();
            scan(d.path(), &opts).unwrap()
        };

        // Over the text cap: the RSA-1024 in it is not seen.
        let big = format!("{RSA_1024_PY}{}\n", "#".repeat(2000));
        let r = scan_one("app.tar", &tar_of(&[("big.py", E::File(big.as_bytes())), ("ok.py", E::File(b"x = 1\n"))]));
        assert!(r.findings.is_empty());
        assert_eq!(r.stats.artefact_parts_not_analysed, 1);
        assert_eq!(
            r.stats.incomplete_because(),
            ["1 member or part of archives, image layers or executables not analysed: encrypted, unreadable, over a \
              size cap, nested too deep or past a limit (see warnings)"]
        );

        // A member in a language without rules, at the top and one archive
        // deeper.
        let swift: &[u8] = b"import CryptoKit\nlet k = P256.Signing.PrivateKey()\n";
        let inner = tar_of(&[("y.swift", E::File(swift))]);
        let r = scan_one("app.tar", &tar_of(&[("x.swift", E::File(swift)), ("inner.tar", E::File(&inner))]));
        assert_eq!(r.stats.unsupported_languages.get("swift"), Some(&2), "{:?}", r.stats);
        assert_eq!(r.stats.artefact_parts_not_analysed, 0);
        assert_eq!(r.stats.incomplete_because(), ["2 files in languages AegisQ has no rules for (swift 2)"]);

        // Encrypted members: every one is counted, past the warning cap too.
        let members: Vec<(String, &[u8], bool)> = (0..20).map(|i| (format!("s{i}.py"), RSA_1024_PY.as_bytes(), false)).collect();
        let refs: Vec<(&str, &[u8], bool)> = members.iter().map(|(n, b, d)| (n.as_str(), *b, *d)).collect();
        let mut zip = zip_of(&refs);
        for sig in [&b"PK\x03\x04"[..], b"PK\x01\x02"] {
            let flag = if sig == b"PK\x03\x04" { 6 } else { 8 };
            let starts: Vec<usize> = zip.windows(4).enumerate().filter(|(_, w)| *w == sig).map(|(i, _)| i).collect();
            for at in starts {
                zip[at + flag] |= 1;
            }
        }
        let r = scan_one("app.jar", &zip);
        assert!(r.findings.is_empty());
        assert_eq!(r.stats.artefact_parts_not_analysed, 20);
        assert!(r.warnings.iter().any(|w| w.ends_with("more warnings about this archive not shown")), "{:?}", r.warnings);

        // An archive whose members are all read is complete.
        let r = scan_one("app.tar", &tar_of(&[("a.py", E::File(RSA_1024_PY.as_bytes()))]));
        assert_eq!(r.findings.len(), 1);
        assert!(r.stats.incomplete_because().is_empty(), "{:?}", r.stats.incomplete_because());
    }

    /// DA-7: each of these scanned as complete with no finding before, while
    /// the RSA-1024 (or MD5) in them went unread.
    #[test]
    fn da_7_files_that_read_as_clean_without_being_analysed() {
        let scan_tree = |files: &[(&str, &[u8])]| {
            let d = tempfile::tempdir().unwrap();
            for (name, bytes) in files {
                let p = d.path().join(name);
                std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                std::fs::write(p, bytes).unwrap();
            }
            scan(d.path(), &ScanOptions::default()).unwrap()
        };
        let names = |r: &ScanResult| -> Vec<(String, Option<usize>, String)> {
            let mut v: Vec<_> =
                r.findings.iter().map(|f| (f.location.path.clone(), f.location.line, f.algorithm.as_ref().unwrap().name.clone())).collect();
            v.sort();
            v
        };
        let row = |p: &str, l: usize, n: &str| (p.to_string(), Some(l), n.to_string());

        // Extensionless scripts get their interpreter's rules; a shell
        // script counts as shell; an interpreter on no list is text.
        let py = format!("#!/usr/bin/env python3.11\n{RSA_1024_PY}");
        let r = scan_tree(&[
            ("bin/tool", py.as_bytes()),
            ("bin/gen", b"#!/bin/bash\nopenssl genrsa 1024\n"),
            ("bin/odd", b"#!/usr/bin/awk -f\n{ print }\n"),
            ("bin/data", b"no shebang\n"),
        ]);
        assert_eq!(names(&r), [row("bin/tool", 3, "RSA-1024")]);
        assert_eq!(r.stats.unsupported_languages.get("shell"), Some(&1));
        assert_eq!(r.stats.not_recognised, 2);

        // UTF-16 with a byte-order mark, both byte orders, and an
        // `aegisq:ignore` comment in UTF-16 is honoured.
        let cs = "using System.Security.Cryptography;\nclass A {\n  void F() { var m = MD5.Create(); }\n  void G() { var m = MD5.Create(); } // aegisq:ignore legacy checksum\n}\n";
        let le: Vec<u8> = [0xFF, 0xFE].into_iter().chain(cs.encode_utf16().flat_map(u16::to_le_bytes)).collect();
        let be: Vec<u8> = [0xFE, 0xFF].into_iter().chain(cs.encode_utf16().flat_map(u16::to_be_bytes)).collect();
        let r = scan_tree(&[("A.cs", &le), ("B.cs", &be)]);
        assert_eq!(names(&r), [row("A.cs", 3, "MD5"), row("A.cs", 4, "MD5"), row("B.cs", 3, "MD5"), row("B.cs", 4, "MD5")]);
        assert_eq!(r.findings.iter().filter(|f| f.suppressed.is_some()).count(), 2);
        assert_eq!(r.stats.skipped_binary, 0);

        // Archives in formats AegisQ does not read are coverage failures,
        // not binary files; a gzip of one source file is one of them.
        let gz = binary::oci::tests::gz(RSA_1024_PY.as_bytes());
        let r = scan_tree(&[
            ("a.py.gz", &gz),
            ("s.tar.xz", b"\xfd7zXZ\x00\x00\x04"),
            ("s.tar.bz2", b"BZh91AY&SY"),
            ("s.tar.zst", b"\x28\xb5\x2f\xfd\x00"),
            ("s.7z", b"7z\xbc\xaf\x27\x1c\x00\x04"),
            ("libx.a", b"!<arch>\nx.o/"),
            ("ok.py", b"x = 1\n"),
        ]);
        let formats: Vec<(&str, usize)> = r.stats.unread_archives.iter().map(|(f, n)| (f.as_str(), *n)).collect();
        assert_eq!(formats, [("7z", 1), ("ar", 1), ("bzip2", 1), ("gzip", 1), ("xz", 1), ("zstd", 1)]);
        assert_eq!(r.stats.skipped_binary, 0);
        assert_eq!(
            r.stats.incomplete_because(),
            ["6 archives or compressed files in a format AegisQ does not read (7z 1, ar 1, bzip2 1, gzip 1, xz 1, zstd 1): content not analysed"]
        );

        // Notebooks: code cells at the notebook's lines; a kernel without
        // rules is counted as such; an unreadable notebook is unreadable.
        let nb = "{\n \"cells\": [\n  {\"cell_type\": \"code\", \"source\": [\n   \"from cryptography.hazmat.primitives.asymmetric import rsa\\n\",\n   \"k = rsa.generate_private_key(public_exponent=65537, key_size=1024)\\n\"\n  ]}\n ],\n \"metadata\": {}\n}\n";
        let r_nb = r#"{"cells": [{"cell_type": "code", "source": ["library(openssl)"]}], "metadata": {"kernelspec": {"language": "R"}}}"#;
        let r = scan_tree(&[("n.ipynb", nb.as_bytes()), ("r.ipynb", r_nb.as_bytes()), ("bad.ipynb", b"{not json")]);
        assert_eq!(names(&r), [row("n.ipynb", 5, "RSA-1024")]);
        assert_eq!(r.stats.unsupported_languages.get("r"), Some(&1));
        assert_eq!(r.stats.skipped_unreadable, 1);
        assert_eq!(r.stats.not_recognised, 0);
        assert_eq!(r.stats.by_kind.get("notebook"), Some(&1));

        // Nothing analysed is never complete: an empty tree, docs only.
        for files in [&[][..], &[("README.md", &b"# x\n"[..])][..]] {
            let r = scan_tree(files);
            assert_eq!(r.stats.files_scanned, 0);
            assert!(r.stats.incomplete_because().iter().any(|w| w.starts_with("no file was analysed")), "{:?}", r.stats);
        }
    }

    /// Every counter that means something in scope was not analysed is a
    /// coverage failure of its own kind (docs/COMPLETENESS_MATRIX.md C1 to
    /// C8 and C14), alone and with one file analysed.
    /// C16: a call that selects its algorithm at run time from a value the
    /// scan cannot resolve is an uncertainty record, not a finding and not
    /// a coverage failure, on disk, in a notebook and inside an archive.
    /// Before, it left nothing: no finding, and a complete scan.
    #[test]
    fn c16_runtime_selected_algorithms_are_uncertainty_records() {
        use binary::oci::tests::{tar_of, E};
        let d = tempfile::tempdir().unwrap();
        let nb = "{\n \"cells\": [\n  {\n   \"cell_type\": \"code\",\n   \"source\": [\n    \"import hashlib\\n\",\n    \"h = hashlib.new(n)\\n\"\n   ]\n  }\n ],\n \"metadata\": {},\n \"nbformat\": 4\n}\n";
        let member = tar_of(&[("c.py", E::File(b"import hashlib\nh = hashlib.new(alg)\n"))]);
        let files: &[(&str, &[u8])] = &[
            ("a.py", b"import hashlib\n# hashlib.new(name) in a comment\nh = hashlib.new(name)\nm = hashlib.new('md5')\n"),
            ("b.ts", b"import { createHash } from 'crypto';\nconst d = 'md5';\ncreateHash(d);\nconst s = \"createHash(x)\";\n"),
            ("n.ipynb", nb.as_bytes()),
            ("app.tar", &member),
        ];
        for (name, bytes) in files {
            std::fs::write(d.path().join(name), bytes).unwrap();
        }
        let r = scan(d.path(), &ScanOptions::default()).unwrap();
        let mut got: Vec<(String, usize, &str)> = r.stats.runtime_selections.iter().map(|x| (x.path.clone(), x.line, x.api)).collect();
        got.sort();
        let nb_line = nb.lines().position(|l| l.contains("hashlib.new")).unwrap() + 1;
        let mut want = vec![("a.py".to_string(), 3, "hashlib.new"), ("n.ipynb".to_string(), nb_line, "hashlib.new")];
        // With syntax analysis the constant is resolved (a finding, so no
        // record) and the string literal is inert; without it, the line is
        // a runtime selection.
        if !cfg!(feature = "ast") {
            want.push(("b.ts".to_string(), 3, "node:crypto"));
        }
        let tar_member = got.iter().find(|(p, ..)| p.contains("c.py")).cloned();
        got.retain(|(p, ..)| !p.contains("c.py"));
        want.sort();
        assert_eq!(got, want);
        let (path, line, _) = tar_member.expect("a member's runtime selection is recorded");
        assert!(path.starts_with("app.tar") && line == 2, "{path}:{line}");
        if cfg!(feature = "ast") {
            assert!(r.findings.iter().any(|f| f.location.path == "b.ts" && f.location.line == Some(3)), "resolved: a finding");
        }
        assert!(r.findings.iter().any(|f| f.location.path == "a.py" && f.location.line == Some(4)), "a literal is a finding");
        // Neither findings nor failures: the scan stays complete, and the
        // records are listed as uncertain.
        assert!(r.stats.incomplete_because().is_empty(), "{:?}", r.stats.incomplete_because());
        let uncertain: Vec<_> = r.stats.coverage_gaps().into_iter().filter(|g| g.class == GapClass::Uncertain).collect();
        assert_eq!(uncertain.len(), 1);
        assert_eq!((uncertain[0].kind, uncertain[0].count), ("runtime-selected-algorithm", r.stats.runtime_selections.len()));
        assert!(uncertain[0].detail.ends_with("what they use is unknown, not safe"), "{}", uncertain[0].detail);
    }

    #[test]
    fn every_failure_counter_makes_the_scan_incomplete() {
        let base = || ScanStats { files_seen: 2, files_scanned: 1, ..Default::default() };
        type Set = Box<dyn Fn(&mut ScanStats)>;
        let cases: Vec<(&str, Set)> = vec![
            ("unsupported-language", Box::new(|s| _ = s.unsupported_languages.insert("swift".into(), 1))),
            (
                "dependency-directory",
                Box::new(|s| {
                    s.skipped_code_directories = 1;
                    s.skipped_directories_total = 1;
                }),
            ),
            ("too-large", Box::new(|s| s.skipped_too_large = 1)),
            ("unreadable", Box::new(|s| s.skipped_unreadable = 1)),
            ("unlistable-directory", Box::new(|s| s.skipped_unlistable_dirs = 1)),
            ("syntax-fallback", Box::new(|s| s.syntax_fallbacks = 1)),
            ("artefact-content", Box::new(|s| s.artefact_parts_not_analysed = 1)),
            ("unread-archive", Box::new(|s| _ = s.unread_archives.insert("xz".into(), 1))),
            ("nothing-analysed", Box::new(|s| s.files_scanned = 0)),
        ];
        assert!(base().incomplete_because().is_empty());
        for (kind, set) in cases {
            let mut s = base();
            set(&mut s);
            let failures: Vec<&str> = s.coverage_gaps().into_iter().filter(|g| g.class == GapClass::Failure).map(|g| g.kind).collect();
            assert_eq!(failures, [kind]);
        }
    }
}
