//! `cargo xtask release`: build, package and check AegisQ release artefacts
//! (docs/RELEASING.md). Formerly scripts/release.py.
//!
//! .github/workflows/release.yml runs every step that produces an artefact
//! through this command, so a local run exercises the same code as the
//! workflow:
//!
//!   version                     print the workspace version
//!   check-tag --tag vX.Y.Z      the tag must name the workspace version
//!   build --target T --out DIR  `cargo auditable build --locked --release` for T
//!                               (SOURCE_DATE_EPOCH, --remap-path-prefix), then a
//!                               deterministic archive of the binary, README,
//!                               CHANGELOG and licences
//!   extras --aegisq BIN --out DIR
//!                               the JSON schemas, shell completions and man pages
//!                               (from BIN), AegisQ's own CBOM (BIN scanning this
//!                               source tree) and one CycloneDX SBOM per release
//!                               target (cargo-cyclonedx), each validated offline
//!                               against the vendored CycloneDX 1.6 schema
//!   sums DIR / check-sums DIR   write or verify DIR/SHA256SUMS (sha256sum -c format)
//!   check-dist --version V DIR  DIR holds exactly the artefacts of a release
//!   compare A B                 are two builds byte-identical (reproducibility)
//!   notes --version V --output FILE
//!                               the CHANGELOG section of V, for the draft release
//!   local --out DIR             the local dry run: build x86_64-unknown-linux-gnu,
//!                               the extras and SHA256SUMS, then verify them
//!
//! Needs cargo with cargo-auditable (build) and cargo-cyclonedx (extras);
//! extras validates the CBOM and SBOMs with the validate-cbom command's code.
//! Missing tools are errors, never skips. Nothing here fetches anything;
//! cargo builds with --locked.
//!
//! The archives are written by this module, not by a library's archive
//! writer: tar headers are POSIX ustar exactly as Python's tarfile wrote them
//! (so the uncompressed tar stream of an archive is the one release.py made),
//! gzip has no file name and a zero mtime, zip entries are sorted with fixed
//! times and modes. The compressed bytes differ from release.py's (miniz_oxide
//! here, zlib there), so two builds are compared with this command on both
//! sides.
//!
//! Exit status: 0 success, 1 a check failed (tag, sums, comparison,
//! validation, build), 2 usage error.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use sha2::{Digest, Sha256};

use crate::common::{hex, repo, TempDir};
use crate::pyjson::{self, Style, DEFAULT, J};

/// A release step or check failed (exit status 1).
#[derive(Debug)]
pub struct ReleaseError(pub String);

type R<T> = Result<T, ReleaseError>;

fn err<T>(msg: impl Into<String>) -> R<T> {
    Err(ReleaseError(msg.into()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    pub pure_rust: bool,
    pub archive: &'static str,
    pub exe: &'static str,
}

/// The release matrix (docs/PLAN_1.0.md 09-03), sorted by name. Linux GNU
/// builds carry every default feature (tree-sitter, probe, bench: C code from
/// tree-sitter and AWS-LC); the others are the pure-Rust scanner
/// (--no-default-features).
pub const TARGETS: [(&str, Target); 5] = [
    ("aarch64-apple-darwin", Target { pure_rust: true, archive: "tar.gz", exe: "aegisq" }),
    ("aarch64-unknown-linux-gnu", Target { pure_rust: false, archive: "tar.gz", exe: "aegisq" }),
    ("x86_64-pc-windows-msvc", Target { pure_rust: true, archive: "zip", exe: "aegisq.exe" }),
    ("x86_64-unknown-linux-gnu", Target { pure_rust: false, archive: "tar.gz", exe: "aegisq" }),
    ("x86_64-unknown-linux-musl", Target { pure_rust: true, archive: "tar.gz", exe: "aegisq" }),
];

/// Copied next to the binary in every archive.
pub const PACKAGED_DOCS: [&str; 4] = ["CHANGELOG.md", "LICENSE-APACHE", "LICENSE-MIT", "README.md"];

/// AegisQ's own CBOM covers the code that is built into the binary and its
/// dependency manifests: test fixtures, examples (which hold deliberately
/// weak and private-key fixtures), fuzz corpora, docs and helper scripts are
/// left out.
pub const SELF_CBOM_EXCLUDES: [&str; 8] =
    ["examples/**", "tests/**", "**/tests/**", "fuzz/**", "docs/**", "tools/**", "scripts/**", "schemas/**"];

const COMPLETIONS: [(&str, &str); 5] =
    [("bash", "aegisq.bash"), ("zsh", "_aegisq"), ("fish", "aegisq.fish"), ("powershell", "_aegisq.ps1"), ("elvish", "aegisq.elv")];

/// What the build paths of the checkout, the target directory and
/// CARGO_HOME become in binaries and SBOMs.
const REMAP_ROOT: &str = "/aegisq";
const REMAP_TARGET: &str = "/target";
const REMAP_CARGO: &str = "/cargo";

pub const NOTES_FOOTER: &str = "
---

This is a draft created by the release workflow; the owner reviews and publishes it. Before relying on an artefact, check it against SHA256SUMS and its build provenance (`sha256sum -c SHA256SUMS`, then `gh attestation verify <file> --repo <owner>/<repo>`), as described in docs/RELEASING.md. AegisQ is an assessment tool: it is not an audit, not FIPS 140-3 validation and not legal advice.
";

const SUMS: &str = "SHA256SUMS";
const SBOM_STEM: &str = "aegisq-release-sbom";

// --- names -----------------------------------------------------------------

fn target_names() -> Vec<&'static str> {
    TARGETS.iter().map(|(n, _)| *n).collect()
}

pub fn target_info(target: &str) -> R<Target> {
    match TARGETS.iter().find(|(n, _)| *n == target) {
        Some((_, t)) => Ok(*t),
        None => err(format!("unknown release target {}; known: {}", py_repr(target), target_names().join(", "))),
    }
}

pub fn archive_name(version: &str, target: &str) -> R<String> {
    Ok(format!("aegisq-{version}-{target}.{}", target_info(target)?.archive))
}

pub fn sbom_name(version: &str, target: &str) -> R<String> {
    target_info(target)?;
    Ok(format!("aegisq-{version}-{target}.sbom.cdx.json"))
}

pub fn self_cbom_name(version: &str) -> String {
    format!("aegisq-{version}.cbom.cdx.json")
}

/// (schemas, completions, man) archive names.
fn extra_names(version: &str) -> [String; 3] {
    [format!("aegisq-{version}-schemas.tar.gz"), format!("aegisq-{version}-completions.tar.gz"), format!("aegisq-{version}-man.tar.gz")]
}

/// Every file a release carries besides SHA256SUMS, sorted.
pub fn expected_artefacts(version: &str) -> Vec<String> {
    let mut names = Vec::new();
    for (t, info) in TARGETS {
        names.push(format!("aegisq-{version}-{t}.{}", info.archive));
        names.push(format!("aegisq-{version}-{t}.sbom.cdx.json"));
    }
    names.push(self_cbom_name(version));
    names.extend(extra_names(version));
    names.sort();
    names
}

// --- small helpers -----------------------------------------------------------

/// Python's repr of a string (single quotes unless the text holds one and
/// no double quote; backslash escapes for control characters).
pub fn py_repr(s: &str) -> String {
    let q = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    let mut out = String::new();
    out.push(q);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == q => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || (0x7f..0xa1).contains(&(c as u32)) || c == '\u{ad}' => out.push_str(&format!("\\x{:02x}", c as u32)),
            c if matches!(c as u32, 0x2028 | 0x2029 | 0xfeff) => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push(q);
    out
}

/// Python's str.splitlines().
fn py_splitlines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut it = text.char_indices().peekable();
    while let Some((i, c)) = it.next() {
        let brk = matches!(c, '\n' | '\r' | '\u{b}' | '\u{c}' | '\u{1c}' | '\u{1d}' | '\u{1e}' | '\u{85}' | '\u{2028}' | '\u{2029}');
        if brk {
            lines.push(&text[start..i]);
            let mut end = i + c.len_utf8();
            if c == '\r' {
                if let Some(&(j, '\n')) = it.peek() {
                    it.next();
                    end = j + 1;
                }
            }
            start = end;
        }
    }
    if start < text.len() {
        lines.push(&text[start..]);
    }
    lines
}

/// os.path.abspath: absolute and lexically normalised (no symlinks resolved).
fn abspath(p: &Path) -> PathBuf {
    use std::path::Component;
    let joined = if p.is_absolute() { p.to_path_buf() } else { std::env::current_dir().unwrap_or_default().join(p) };
    let mut out = PathBuf::new();
    for c in joined.components() {
        match c {
            Component::ParentDir => {
                if !out.pop() {
                    out.push(c);
                }
            }
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

fn path_str(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

pub fn file_sha256(path: &Path) -> R<String> {
    let mut f = fs::File::open(path).map_err(|e| ReleaseError(format!("cannot read {}: {e}", path.display())))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).map_err(|e| ReleaseError(format!("cannot read {}: {e}", path.display())))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()))
}

fn io_err(what: &Path) -> impl Fn(std::io::Error) -> ReleaseError + '_ {
    move |e| ReleaseError(format!("{}: {e}", what.display()))
}

// --- version, tag, date --------------------------------------------------------

pub fn workspace_version(manifest: &Path) -> R<String> {
    let text = fs::read_to_string(manifest).map_err(io_err(manifest))?;
    let data: toml::Table = text.parse().map_err(|e| ReleaseError(format!("{}: {e}", manifest.display())))?;
    let version = data
        .get("workspace")
        .and_then(|w| w.get("package"))
        .and_then(|p| p.get("version"))
        .and_then(|v| v.as_str())
        .filter(|v| !v.is_empty());
    match version {
        Some(v) => Ok(v.to_string()),
        None => err(format!("{} has no [workspace.package] version", manifest.display())),
    }
}

/// The version a tag v<major>.<minor>.<patch>[-<pre-release>] names.
fn tag_version(tag: &str) -> Option<&str> {
    let v = tag.strip_prefix('v')?;
    let (core, pre) = match v.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (v, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit())) {
        return None;
    }
    if let Some(p) = pre {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.') {
            return None;
        }
    }
    Some(v)
}

/// A release tag is exactly v<workspace version>, and never a -dev version.
pub fn check_tag(tag: &str, version: &str) -> R<()> {
    let Some(named) = tag_version(tag) else {
        return err(format!("tag {} is not v<major>.<minor>.<patch>[-<pre-release>]", py_repr(tag)));
    };
    if named != version {
        return err(format!("tag {tag} does not match the workspace version {version} (expected v{version})"));
    }
    let pre = version.split_once('-').map(|(_, p)| p).unwrap_or("");
    if pre.split('.').any(|p| p == "dev") {
        return err(format!("version {version} is a development version; set the release version before tagging"));
    }
    Ok(())
}

/// SOURCE_DATE_EPOCH from the environment, else the commit time of HEAD.
pub fn source_date_epoch(env_value: Option<&str>, root: &Path) -> R<u64> {
    let value = match env_value {
        Some(v) => v.to_string(),
        None => {
            let out = Command::new("git")
                .arg("-C")
                .arg(root)
                .args(["log", "-1", "--format=%ct"])
                .stdin(Stdio::null())
                .stderr(Stdio::inherit())
                .output();
            match out {
                Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
                Ok(o) => {
                    return err(format!(
                        "SOURCE_DATE_EPOCH is unset and the commit time of {} cannot be read: git log failed with {}",
                        root.display(),
                        o.status
                    ))
                }
                Err(e) => return err(format!("SOURCE_DATE_EPOCH is unset and the commit time of {} cannot be read: {e}", root.display())),
            }
        }
    };
    if value.is_empty() || value.len() > 12 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return err(format!("SOURCE_DATE_EPOCH must be a whole number of seconds, got {}", py_repr(&value)));
    }
    Ok(value.parse().expect("at most 12 digits"))
}

fn env_epoch(root: &Path) -> R<u64> {
    let v = std::env::var("SOURCE_DATE_EPOCH").ok();
    source_date_epoch(v.as_deref(), root)
}

// --- build -----------------------------------------------------------------

pub fn build_command(target: &str) -> R<Vec<String>> {
    let info = target_info(target)?;
    let mut cmd: Vec<String> =
        ["cargo", "auditable", "build", "--locked", "--release", "--target", target, "-p", "aegisq-cli", "--bin", "aegisq"]
            .iter()
            .map(|s| s.to_string())
            .collect();
    if info.pure_rust {
        cmd.push("--no-default-features".into());
    }
    Ok(cmd)
}

/// (path, replacement) pairs, shortest path first: rustc applies the last
/// matching --remap-path-prefix, so a more specific path wins.
fn remaps(root: &str, target_dir: &str, cargo_home: &str) -> Vec<(String, String)> {
    let mut pairs = vec![
        (root.to_string(), REMAP_ROOT.to_string()),
        (target_dir.to_string(), REMAP_TARGET.to_string()),
        (cargo_home.to_string(), REMAP_CARGO.to_string()),
    ];
    pairs.sort_by_key(|p| p.0.chars().count());
    pairs
}

/// The variables `cargo run` sets for the program it runs (this one). They
/// describe xtask, not the build, so they are not passed on to cargo.
fn is_cargo_run_var(name: &str) -> bool {
    name.starts_with("CARGO_PKG_")
        || matches!(
            name,
            "CARGO_MANIFEST_DIR"
                | "CARGO_MANIFEST_PATH"
                | "CARGO_CRATE_NAME"
                | "CARGO_BIN_NAME"
                | "CARGO_PRIMARY_PACKAGE"
                | "CARGO_RUSTC_CURRENT_DIR"
        )
}

/// The environment this process passes on to the tools it runs.
pub fn base_env() -> BTreeMap<String, String> {
    std::env::vars().filter(|(k, _)| !is_cargo_run_var(k)).collect()
}

pub fn build_env(
    environ: &BTreeMap<String, String>,
    root: &str,
    target_dir: &str,
    cargo_home: &str,
    epoch: u64,
    target: &str,
) -> R<BTreeMap<String, String>> {
    let info = target_info(target)?;
    let mut env = environ.clone();
    // Only these flags reach rustc: a caller's RUSTFLAGS (target-cpu=native,
    // say) would make the binary differ from the published one.
    for name in ["RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS"] {
        env.remove(name);
    }
    let pairs = remaps(root, target_dir, cargo_home);
    let flags: Vec<String> = pairs.iter().map(|(p, n)| format!("--remap-path-prefix={p}={n}")).collect();
    env.insert("CARGO_ENCODED_RUSTFLAGS".into(), flags.join("\x1f"));
    env.insert("SOURCE_DATE_EPOCH".into(), epoch.to_string());
    if !info.pure_rust {
        // tree-sitter and AWS-LC are C; their __FILE__ strings get the same mapping.
        let maps: Vec<String> = pairs.iter().map(|(p, n)| format!("-ffile-prefix-map={p}={n}")).collect();
        let maps = maps.join(" ");
        for name in ["CFLAGS", "CXXFLAGS"] {
            let value = match environ.get(name).filter(|v| !v.is_empty()) {
                Some(v) => format!("{v} {maps}"),
                None => maps.clone(),
            };
            env.insert(name.into(), value);
        }
    }
    Ok(env)
}

/// How a command's output is handled.
#[derive(Clone, Copy, PartialEq)]
enum Out {
    Inherit,
    Null,
    Capture,
}

fn run(cmd: &[String], cwd: Option<&Path>, env: Option<&BTreeMap<String, String>>, out: Out) -> R<Vec<u8>> {
    eprintln!("+ {}", cmd.join(" "));
    let mut c = Command::new(&cmd[0]);
    c.args(&cmd[1..]).stdin(Stdio::null());
    if let Some(d) = cwd {
        c.current_dir(d);
    }
    c.env_clear().envs(env.cloned().unwrap_or_else(base_env));
    c.stdout(match out {
        Out::Inherit => Stdio::inherit(),
        Out::Null => Stdio::null(),
        Out::Capture => Stdio::piped(),
    });
    let result = c.output();
    match result {
        Err(e) => err(format!("{} not found: {e}", cmd[0])),
        Ok(o) if !o.status.success() => {
            let code = o.status.code().map(|c| c.to_string()).unwrap_or_else(|| o.status.to_string());
            let head: Vec<&str> = cmd.iter().take(3).map(String::as_str).collect();
            err(format!("{} failed with exit status {code}", head.join(" ")))
        }
        Ok(o) => Ok(o.stdout),
    }
}

fn cargo_target_dir(root: &Path) -> R<String> {
    if let Some(d) = std::env::var_os("CARGO_TARGET_DIR").filter(|d| !d.is_empty()) {
        return Ok(path_str(&abspath(Path::new(&d))));
    }
    let cmd: Vec<String> = ["cargo", "metadata", "--locked", "--format-version", "1", "--no-deps"].iter().map(|s| s.to_string()).collect();
    let out = run(&cmd, Some(root), None, Out::Capture)?;
    let meta: serde_json::Value =
        serde_json::from_slice(&out).map_err(|e| ReleaseError(format!("cargo metadata printed bad JSON: {e}")))?;
    match meta.get("target_directory").and_then(|v| v.as_str()) {
        Some(d) => Ok(d.to_string()),
        None => err("cargo metadata has no target_directory"),
    }
}

fn cargo_home() -> String {
    match std::env::var_os("CARGO_HOME").filter(|d| !d.is_empty()) {
        Some(h) => path_str(&abspath(Path::new(&h))),
        None => {
            // os.path.expanduser("~"): USERPROFILE on Windows, HOME elsewhere.
            let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
            let home = std::env::var_os(var).unwrap_or_default();
            path_str(&abspath(&Path::new(&home).join(".cargo")))
        }
    }
}

pub fn check_unchanged(path: &Path, before: &str) -> R<()> {
    if file_sha256(path)? != before {
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        return err(format!("{name} changed during the build; release builds use the committed lockfile"));
    }
    Ok(())
}

/// Builds and archives one target: (archive, binary).
pub fn build(target: &str, out_dir: &Path, root: &Path, epoch: Option<u64>) -> R<(PathBuf, PathBuf)> {
    let info = target_info(target)?;
    let version = workspace_version(&root.join("Cargo.toml"))?;
    let epoch = match epoch {
        Some(e) => e,
        None => env_epoch(root)?,
    };
    let target_dir = cargo_target_dir(root)?;
    let lock = root.join("Cargo.lock");
    let before = file_sha256(&lock)?;
    let env = build_env(&base_env(), &path_str(root), &target_dir, &cargo_home(), epoch, target)?;
    run(&build_command(target)?, Some(root), Some(&env), Out::Inherit)?;
    check_unchanged(&lock, &before)?;
    let binary = Path::new(&target_dir).join(target).join("release").join(info.exe);
    fs::create_dir_all(out_dir).map_err(io_err(out_dir))?;
    let out = out_dir.join(archive_name(&version, target)?);
    package(&binary, root, &out, &format!("aegisq-{version}-{target}"), info.archive, info.exe, epoch)?;
    println!("{}  {}", file_sha256(&out)?, out.display());
    Ok((out, binary))
}

// --- deterministic archives --------------------------------------------------

/// One archive member: a directory (data None) or a regular file.
pub struct Entry {
    pub name: String,
    pub data: Option<Vec<u8>>,
    pub mode: u32,
}

fn octal(field: &mut [u8], value: u64) -> R<()> {
    // Python's tarfile (ustar): digits-1 zero-padded octal digits and a NUL.
    let digits = field.len() - 1;
    let s = format!("{value:0digits$o}");
    if s.len() > digits {
        return err(format!("{value} does not fit a ustar header field"));
    }
    field[..digits].copy_from_slice(s.as_bytes());
    field[digits] = 0;
    Ok(())
}

/// Splits a name longer than 100 bytes into ustar's prefix and name at the
/// first `/` that makes both fit, as Python's tarfile does.
fn split_ustar_name(name: &str) -> R<(String, String)> {
    if name.len() <= 100 {
        return Ok((String::new(), name.to_string()));
    }
    for (i, _) in name.match_indices('/') {
        let (prefix, rest) = (&name[..i], &name[i + 1..]);
        if prefix.len() <= 155 && rest.len() <= 100 {
            return Ok((prefix.to_string(), rest.to_string()));
        }
    }
    err(format!("name is too long for ustar: {name}"))
}

fn ustar_header(name: &str, mode: u32, size: u64, mtime: u64, dir: bool) -> R<[u8; 512]> {
    let mut h = [0u8; 512];
    let full = if dir && !name.ends_with('/') { format!("{name}/") } else { name.to_string() };
    let (prefix, short) = split_ustar_name(&full)?;
    h[..short.len()].copy_from_slice(short.as_bytes());
    octal(&mut h[100..108], u64::from(mode))?;
    octal(&mut h[108..116], 0)?;
    octal(&mut h[116..124], 0)?;
    octal(&mut h[124..136], size)?;
    octal(&mut h[136..148], mtime)?;
    h[148..156].copy_from_slice(b"        ");
    h[156] = if dir { b'5' } else { b'0' };
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    // devmajor and devminor stay empty for files and directories, as tarfile
    // leaves them.
    h[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    let s = format!("{sum:06o}\0");
    h[148..155].copy_from_slice(s.as_bytes());
    Ok(h)
}

/// The uncompressed tar stream of `entries`, sorted by name, padded to
/// tarfile's 10240-byte records.
pub fn tar_bytes(entries: &mut [Entry], epoch: u64) -> R<Vec<u8>> {
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    let mut out = Vec::new();
    for e in entries.iter() {
        match &e.data {
            None => out.extend_from_slice(&ustar_header(&e.name, e.mode, 0, epoch, true)?),
            Some(d) => {
                out.extend_from_slice(&ustar_header(&e.name, e.mode, d.len() as u64, epoch, false)?);
                out.extend_from_slice(d);
                out.resize(out.len().div_ceil(512) * 512, 0);
            }
        }
    }
    out.resize(out.len() + 1024, 0);
    out.resize(out.len().div_ceil(10240) * 10240, 0);
    Ok(out)
}

fn write_tar_gz(out: &Path, entries: &mut [Entry], epoch: u64) -> R<()> {
    let tar = tar_bytes(entries, epoch)?;
    let mut gz = flate2::GzBuilder::new().mtime(0).write(Vec::new(), flate2::Compression::best());
    gz.write_all(&tar).map_err(io_err(out))?;
    let data = gz.finish().map_err(io_err(out))?;
    fs::write(out, data).map_err(io_err(out))
}

fn write_zip(out: &Path, entries: &mut [Entry], epoch: u64) -> R<()> {
    use zip::write::SimpleFileOptions;
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    // Zip timestamps start in 1980.
    let t = time::OffsetDateTime::from_unix_timestamp(epoch.max(315_532_800) as i64)
        .map_err(|e| ReleaseError(format!("SOURCE_DATE_EPOCH {epoch}: {e}")))?;
    let stamp = zip::DateTime::from_date_and_time(t.year() as u16, t.month() as u8, t.day(), t.hour(), t.minute(), t.second())
        .map_err(|e| ReleaseError(format!("SOURCE_DATE_EPOCH {epoch} cannot be a zip time: {e}")))?;
    let file = fs::File::create(out).map_err(io_err(out))?;
    let mut zw = zip::ZipWriter::new(file);
    let zerr = |e: zip::result::ZipError| ReleaseError(format!("{}: {e}", out.display()));
    for e in entries.iter() {
        // Unix attributes on every host (the zip crate would mark entries
        // made on Windows as DOS), with the DOS directory bit on directories,
        // as Python's zipfile wrote them.
        let base = SimpleFileOptions::default().last_modified_time(stamp).system(zip::System::Unix);
        match &e.data {
            None => {
                let opts = base.compression_method(zip::CompressionMethod::Stored).external_attributes(((0o040000 | e.mode) << 16) | 0x10);
                zw.add_directory(format!("{}/", e.name), opts).map_err(zerr)?;
            }
            Some(d) => {
                let opts = base
                    .compression_method(zip::CompressionMethod::Deflated)
                    .compression_level(Some(9))
                    .external_attributes((0o100000 | e.mode) << 16);
                zw.start_file(e.name.as_str(), opts).map_err(zerr)?;
                zw.write_all(d).map_err(io_err(out))?;
            }
        }
    }
    zw.finish().map_err(zerr)?;
    Ok(())
}

fn read_regular(path: &Path) -> R<Vec<u8>> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_file() => fs::read(path).map_err(io_err(path)),
        _ => err(format!("{} is not a regular file", path.display())),
    }
}

/// Archives the binary and PACKAGED_DOCS under dirname/, byte-for-byte
/// repeatable: sorted entries, fixed times, owners and modes.
pub fn package(binary: &Path, src_root: &Path, out: &Path, dirname: &str, archive: &str, exe_name: &str, epoch: u64) -> R<()> {
    let mut entries = vec![
        Entry { name: dirname.to_string(), data: None, mode: 0o755 },
        Entry { name: format!("{dirname}/{exe_name}"), data: Some(read_regular(binary)?), mode: 0o755 },
    ];
    for doc in PACKAGED_DOCS {
        entries.push(Entry { name: format!("{dirname}/{doc}"), data: Some(read_regular(&src_root.join(doc))?), mode: 0o644 });
    }
    match archive {
        "zip" => write_zip(out, &mut entries, epoch),
        "tar.gz" => write_tar_gz(out, &mut entries, epoch),
        other => err(format!("unknown archive format {}", py_repr(other))),
    }
}

fn walk_tree(dir: &Path, rel: &str, prefix: &str, entries: &mut Vec<Entry>) -> R<()> {
    let mut names = Vec::new();
    for e in fs::read_dir(dir).map_err(io_err(dir))? {
        let e = e.map_err(io_err(dir))?;
        names.push(e.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    for name in names {
        let path = dir.join(&name);
        let child = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
        let meta = fs::symlink_metadata(&path).map_err(io_err(&path))?;
        if meta.file_type().is_symlink() {
            // A link to a directory is refused as a link; any other link as
            // not a regular file, as os.walk and _read did.
            if fs::metadata(&path).map(|m| m.is_dir()).unwrap_or(false) {
                return err(format!("{} is a symbolic link", path.display()));
            }
            return err(format!("{} is not a regular file", path.display()));
        }
        if meta.is_dir() {
            entries.push(Entry { name: format!("{prefix}/{child}"), data: None, mode: 0o755 });
            walk_tree(&path, &child, prefix, entries)?;
        } else {
            entries.push(Entry { name: format!("{prefix}/{child}"), data: Some(read_regular(&path)?), mode: 0o644 });
        }
    }
    Ok(())
}

/// A deterministic .tar.gz of the regular files under tree, below prefix/.
pub fn tar_tree(tree: &Path, out: &Path, prefix: &str, epoch: u64) -> R<()> {
    let mut entries = vec![Entry { name: prefix.to_string(), data: None, mode: 0o755 }];
    walk_tree(tree, "", prefix, &mut entries)?;
    write_tar_gz(out, &mut entries, epoch)
}

// --- SHA256SUMS ----------------------------------------------------------------

fn listable(dist: &Path) -> R<Vec<String>> {
    let mut names = Vec::new();
    for e in fs::read_dir(dist).map_err(io_err(dist))? {
        let e = e.map_err(io_err(dist))?;
        let Ok(name) = e.file_name().into_string() else {
            return err(format!("{}: a file name is not UTF-8", dist.display()));
        };
        names.push(name);
    }
    names.sort();
    let mut out = Vec::new();
    for name in names {
        if name == SUMS {
            continue;
        }
        let path = dist.join(&name);
        if !fs::symlink_metadata(&path).map(|m| m.file_type().is_file()).unwrap_or(false) {
            return err(format!("{} is not a regular file; release directories hold artefacts only", path.display()));
        }
        out.push(name);
    }
    Ok(out)
}

pub fn write_sums(dist: &Path) -> R<Vec<String>> {
    let mut lines = Vec::new();
    for name in listable(dist)? {
        lines.push(format!("{}  {name}\n", file_sha256(&dist.join(&name))?));
    }
    if lines.is_empty() {
        return err(format!("{} holds no artefacts", dist.display()));
    }
    let path = dist.join(SUMS);
    fs::write(&path, lines.concat()).map_err(io_err(&path))?;
    Ok(lines)
}

pub fn read_sums(dist: &Path) -> R<BTreeMap<String, String>> {
    let path = dist.join(SUMS);
    let mut data = Vec::new();
    let read = fs::File::open(&path).and_then(|f| f.take(1 << 20).read_to_end(&mut data));
    if let Err(e) = read {
        return err(format!("cannot read {}: {e}", path.display()));
    }
    let text = match String::from_utf8(data) {
        Ok(t) => t,
        Err(e) => return err(format!("cannot read {}: {e}", path.display())),
    };
    let mut sums = BTreeMap::new();
    for (n, line) in py_splitlines(&text).into_iter().enumerate() {
        let (digest, name, sep) = match line.split_once("  ") {
            Some((d, n)) => (d, n, true),
            None => (line, "", false),
        };
        let ok = sep
            && digest.len() == 64
            && digest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            && !name.is_empty()
            && !name.contains('/')
            && !name.contains('\\')
            && !matches!(name, "." | ".." | SUMS);
        if !ok {
            let head: String = line.chars().take(120).collect();
            return err(format!("{SUMS} line {} is not `<sha256>  <file name>`: {}", n + 1, py_repr(&head)));
        }
        if sums.contains_key(name) {
            return err(format!("{SUMS} lists {name} twice"));
        }
        sums.insert(name.to_string(), digest.to_string());
    }
    if sums.is_empty() {
        return err(format!("{SUMS} is empty"));
    }
    Ok(sums)
}

/// dist holds exactly the release's artefacts (and possibly SHA256SUMS).
pub fn check_dist(dist: &Path, version: &str) -> R<()> {
    let present: BTreeSet<String> = listable(dist)?.into_iter().collect();
    let expected: BTreeSet<String> = expected_artefacts(version).into_iter().collect();
    let mut problems: Vec<String> = expected.difference(&present).map(|n| format!("missing {n}")).collect();
    problems.extend(present.difference(&expected).map(|n| format!("unexpected {n}")));
    if !problems.is_empty() {
        return err(format!("{}: {}", dist.display(), problems.join("; ")));
    }
    Ok(())
}

/// Every file is listed, every listed file exists, every hash matches.
pub fn check_sums(dist: &Path) -> R<BTreeMap<String, String>> {
    let sums = read_sums(dist)?;
    let present: BTreeSet<String> = listable(dist)?.into_iter().collect();
    let mut problems: Vec<String> =
        present.iter().filter(|n| !sums.contains_key(*n)).map(|n| format!("{n}: not listed in {SUMS}")).collect();
    for (name, digest) in &sums {
        if !present.contains(name) {
            problems.push(format!("{name}: listed in {SUMS} but missing"));
        } else if &file_sha256(&dist.join(name))? != digest {
            problems.push(format!("{name}: SHA-256 differs from {SUMS}"));
        }
    }
    if !problems.is_empty() {
        return err(problems.join("; "));
    }
    Ok(sums)
}

// --- SBOMs, CBOM, extras -----------------------------------------------------

pub fn sbom_command(root: &Path, target: &str) -> R<Vec<String>> {
    let manifest = path_str(&root.join("crates").join("aegisq-cli").join("Cargo.toml"));
    let mut cmd: Vec<String> = [
        "cargo",
        "cyclonedx",
        "--manifest-path",
        &manifest,
        "-f",
        "json",
        "--spec-version",
        "1.6",
        "--target",
        target,
        "--override-filename",
        SBOM_STEM,
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    if target_info(target)?.pure_rust {
        cmd.push("--no-default-features".into());
    }
    Ok(cmd)
}

fn path_forms(root: &str) -> Vec<String> {
    let fwd = root.replace('\\', "/");
    let first = if fwd.starts_with('/') { fwd.clone() } else { format!("/{fwd}") };
    let mut forms: Vec<String> = Vec::new();
    for f in [first, fwd, root.to_string()] {
        if !forms.contains(&f) {
            forms.push(f);
        }
    }
    // Longest first, so the URL form (file:///D:/...) loses its extra slash.
    forms.sort_by_key(|f| std::cmp::Reverse(f.chars().count()));
    forms
}

/// Replaces the build machine's paths in a JSON document: each of roots is a
/// path and its replacement.
pub fn strip_build_paths(text: &str, roots: &[(String, String)]) -> R<String> {
    let mut pairs: Vec<(String, String)> = roots.to_vec();
    pairs.sort_by_key(|p| std::cmp::Reverse(p.0.chars().count()));
    let clean_str = |s: &str| -> String {
        let mut value = s.to_string();
        for (root, new) in &pairs {
            for form in path_forms(root) {
                value = value.replace(&form, new);
            }
        }
        value
    };
    fn clean(v: &J, f: &dyn Fn(&str) -> String) -> J {
        match v {
            J::Str(s) => J::Str(f(s)),
            J::Arr(a) => J::Arr(a.iter().map(|x| clean(x, f)).collect()),
            J::Obj(o) => {
                let mut out = J::Obj(Vec::new());
                for (k, x) in o {
                    out.set(&f(k), clean(x, f));
                }
                out
            }
            other => other.clone(),
        }
    }
    let doc = pyjson::parse(text.as_bytes()).map_err(|e| ReleaseError(format!("the SBOM is not JSON: {e}")))?;
    let cleaned = pyjson::dumps(&clean(&doc, &clean_str), Style { indent: Some(2), ascii: false, ..DEFAULT }) + "\n";
    for (root, _) in &pairs {
        if path_forms(root).iter().any(|form| form != "/" && cleaned.contains(form.as_str())) {
            return err(format!("a build path ({root}) is still in the document"));
        }
    }
    Ok(cleaned)
}

/// Validates with the validate-cbom command (validate_cbom.rs).
fn validate_cyclonedx(path: &Path) -> R<()> {
    eprintln!("+ cargo xtask validate-cbom {}", path.display());
    let code = crate::validate_cbom::main(vec![path_str(path)]);
    if code != 0 {
        return err(format!(
            "{} is not valid CycloneDX 1.6 (above): cargo xtask validate-cbom failed with exit status {code}",
            path.display()
        ));
    }
    Ok(())
}

/// cargo-cyclonedx's SBOM of aegisq-cli for target, with build paths removed.
pub fn sbom(target: &str, out: &Path, root: &Path, epoch: Option<u64>) -> R<()> {
    let epoch = match epoch {
        Some(e) => e,
        None => env_epoch(root)?,
    };
    let lock = root.join("Cargo.lock");
    let before = file_sha256(&lock)?;
    let crates = root.join("crates");
    let mut members = Vec::new();
    for e in fs::read_dir(&crates).map_err(io_err(&crates))? {
        members.push(e.map_err(io_err(&crates))?.file_name());
    }
    members.sort();
    let mut written: Vec<PathBuf> = members.iter().map(|c| crates.join(c).join(format!("{SBOM_STEM}.json"))).collect();
    written.push(root.join("xtask").join(format!("{SBOM_STEM}.json")));
    let mut env = base_env();
    env.insert("SOURCE_DATE_EPOCH".into(), epoch.to_string());
    let result = (|| -> R<String> {
        run(&sbom_command(root, target)?, Some(root), Some(&env), Out::Inherit)?;
        check_unchanged(&lock, &before)?;
        let p = crates.join("aegisq-cli").join(format!("{SBOM_STEM}.json"));
        fs::read_to_string(&p).map_err(io_err(&p))
    })();
    // cargo-cyclonedx writes one file per workspace member; only the CLI's is kept.
    for path in &written {
        if path.is_file() {
            let _ = fs::remove_file(path);
        }
    }
    let text = result?;
    let roots = [(path_str(root), REMAP_ROOT.to_string()), (cargo_home(), REMAP_CARGO.to_string())];
    let cleaned = strip_build_paths(&text, &roots)?;
    fs::write(out, cleaned).map_err(io_err(out))?;
    validate_cyclonedx(out)
}

pub fn self_cbom_command(aegisq: &str, src: &str, cbom_out: &str, json_out: &str) -> Vec<String> {
    let mut cmd: Vec<String> = vec![aegisq.into(), "scan".into(), src.into(), "--reproducible".into()];
    for glob in SELF_CBOM_EXCLUDES {
        cmd.push("--exclude".into());
        cmd.push(glob.into());
    }
    cmd.extend(["--cbom", cbom_out, "--format", "json", "--output", json_out].iter().map(|s| s.to_string()));
    cmd
}

/// `aegisq-[a-z-]+\.v[0-9]+\.schema\.json`
fn is_release_schema(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("aegisq-").and_then(|r| r.strip_suffix(".schema.json")) else {
        return false;
    };
    let Some((stem, ver)) = rest.rsplit_once(".v") else {
        return false;
    };
    !stem.is_empty()
        && stem.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
        && !ver.is_empty()
        && ver.bytes().all(|b| b.is_ascii_digit())
}

pub fn extras(aegisq: &Path, out_dir: &Path, root: &Path, epoch: Option<u64>, sbom_targets: &[String]) -> R<Vec<PathBuf>> {
    let version = workspace_version(&root.join("Cargo.toml"))?;
    let epoch = match epoch {
        Some(e) => e,
        None => env_epoch(root)?,
    };
    let mut env = base_env();
    env.insert("SOURCE_DATE_EPOCH".into(), epoch.to_string());
    let [schemas_name, completions_name, man_name] = extra_names(&version);
    let aegisq = path_str(aegisq);
    fs::create_dir_all(out_dir).map_err(io_err(out_dir))?;
    let mut outputs = Vec::new();
    {
        let stage = TempDir::try_new("aegisq-release").map_err(|e| ReleaseError(format!("temporary directory: {e}")))?;
        let schemas = stage.0.join("schemas");
        fs::create_dir_all(&schemas).map_err(io_err(&schemas))?;
        let src = root.join("schemas");
        let mut names = Vec::new();
        for e in fs::read_dir(&src).map_err(io_err(&src))? {
            names.push(e.map_err(io_err(&src))?.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        let mut copied = 0;
        for name in names.iter().filter(|n| is_release_schema(n)) {
            fs::copy(src.join(name), schemas.join(name)).map_err(io_err(&src.join(name)))?;
            copied += 1;
        }
        if copied == 0 {
            return err("no schemas/aegisq-*.schema.json found");
        }
        outputs.push(out_dir.join(&schemas_name));
        tar_tree(&schemas, &outputs[outputs.len() - 1], &format!("aegisq-{version}-schemas"), epoch)?;

        let completions = stage.0.join("completions");
        fs::create_dir_all(&completions).map_err(io_err(&completions))?;
        for (shell, file_name) in COMPLETIONS {
            let target = path_str(&completions.join(file_name));
            let cmd: Vec<String> =
                [aegisq.as_str(), "generate", "completions", shell, "--output", &target].iter().map(|s| s.to_string()).collect();
            run(&cmd, None, Some(&env), Out::Inherit)?;
        }
        outputs.push(out_dir.join(&completions_name));
        tar_tree(&completions, &outputs[outputs.len() - 1], &format!("aegisq-{version}-completions"), epoch)?;

        let man = stage.0.join("man");
        let cmd: Vec<String> = [aegisq.as_str(), "generate", "man", "--out-dir", &path_str(&man)].iter().map(|s| s.to_string()).collect();
        run(&cmd, None, Some(&env), Out::Inherit)?;
        outputs.push(out_dir.join(&man_name));
        tar_tree(&man, &outputs[outputs.len() - 1], &format!("aegisq-{version}-man"), epoch)?;

        let cbom = out_dir.join(self_cbom_name(&version));
        let cmd = self_cbom_command(&aegisq, &path_str(root), &path_str(&cbom), &path_str(&stage.0.join("self.json")));
        run(&cmd, None, Some(&env), Out::Null)?;
        validate_cyclonedx(&cbom)?;
        outputs.push(cbom);
    }
    let all: Vec<String> = target_names().into_iter().map(String::from).collect();
    for target in if sbom_targets.is_empty() { &all } else { sbom_targets } {
        let out = out_dir.join(sbom_name(&version, target)?);
        sbom(target, &out, root, Some(epoch))?;
        outputs.push(out);
    }
    for path in &outputs {
        println!("{}  {}", file_sha256(path)?, path.display());
    }
    Ok(outputs)
}

// --- notes -------------------------------------------------------------------

pub fn release_notes(changelog: &Path, version: &str) -> R<String> {
    let text = fs::read_to_string(changelog).map_err(io_err(changelog))?;
    let head = format!("## [{version}]");
    let missing = || err(format!("{} has no `## [{version}]` section; finalise the CHANGELOG before tagging", changelog.display()));
    // The first line that starts with the heading and ends in a newline.
    let mut pos = 0;
    let body_start = loop {
        let Some(rel) = text[pos..].find(&head) else {
            return missing();
        };
        let at = pos + rel;
        let line_start = at == 0 || text.as_bytes()[at - 1] == b'\n';
        if line_start {
            if let Some(nl) = text[at..].find('\n') {
                break at + nl + 1;
            }
        }
        pos = at + 1;
    };
    // Up to the next line that starts with "## ", or the end.
    let mut end = text.len();
    let mut i = body_start;
    while i <= text.len() {
        if text[i..].starts_with("## ") {
            end = i;
            break;
        }
        match text[i..].find('\n') {
            Some(nl) => i += nl + 1,
            None => break,
        }
    }
    let section = text[body_start..end].trim();
    if section.is_empty() {
        return missing();
    }
    Ok(format!("{section}\n{NOTES_FOOTER}"))
}

// --- command line ------------------------------------------------------------

fn compare(a: &Path, b: &Path) -> u8 {
    for path in [a, b] {
        if !path.is_file() {
            eprintln!("error: {} is not a file", path.display());
            return 2;
        }
    }
    let (ha, hb) = match (file_sha256(a), file_sha256(b)) {
        (Ok(x), Ok(y)) => (x, y),
        (Err(e), _) | (_, Err(e)) => {
            eprintln!("error: {}", e.0);
            return 1;
        }
    };
    println!("{ha}  {}\n{hb}  {}", a.display(), b.display());
    if ha == hb {
        println!("reproducible: the two builds are byte-identical");
        0
    } else {
        println!("NOT reproducible: the two builds differ (non-gating; see docs/RELEASING.md)");
        1
    }
}

const USAGE: &str = "usage: cargo xtask release [-h] {check-tag,version,build,extras,sums,check-sums,check-dist,compare,notes,local} ...";

const HELP: &str = "Build, package and check AegisQ release artefacts (docs/RELEASING.md).

commands:
  check-tag --tag TAG [--manifest M]     the tag must be v<workspace version>
  version [--manifest M]                 print the workspace version
  build --target T --out DIR             build and archive one target
  extras --aegisq BIN --out DIR [--sbom-target T ...]
                                         schemas, completions, man pages, self-CBOM and SBOMs
  sums DIR                               write DIR/SHA256SUMS
  check-sums DIR                         verify DIR/SHA256SUMS lists exactly the files in DIR
  check-dist --version V DIR             DIR holds exactly the artefacts of VERSION
  compare A B                            are two builds byte-identical
  notes --version V [--changelog F] --output FILE
                                         the CHANGELOG section of VERSION, for the draft release
  local --out DIR                        the local dry run for x86_64-unknown-linux-gnu";

/// Parsed options of one command: named values (repeatable) and positionals.
struct Parsed {
    named: BTreeMap<&'static str, Vec<String>>,
    positional: Vec<String>,
}

impl Parsed {
    fn one(&self, k: &str) -> Option<&str> {
        self.named.get(k).and_then(|v| v.last()).map(String::as_str)
    }
}

/// Parses `args` for a command taking `options` (each needs a value) and
/// `npos` positionals; `required` options must be given.
fn parse(cmd: &str, args: &[String], options: &[&'static str], required: &[&'static str], positionals: &[&str]) -> Result<Parsed, String> {
    let mut p = Parsed { named: BTreeMap::new(), positional: Vec::new() };
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a.starts_with("--") && a.len() > 2 {
            let (flag, inline) = match a.split_once('=') {
                Some((f, v)) => (f.to_string(), Some(v.to_string())),
                None => (a.clone(), None),
            };
            let Some(opt) = options.iter().find(|o| **o == flag) else {
                return Err(format!("unrecognized arguments: {a}"));
            };
            let value = match inline {
                Some(v) => v,
                None => {
                    i += 1;
                    match args.get(i) {
                        Some(v) if !(v.starts_with('-') && v.len() > 1) => v.clone(),
                        _ => return Err(format!("argument {opt}: expected one argument")),
                    }
                }
            };
            p.named.entry(opt).or_default().push(value);
        } else if a == "-h" || a == "--help" {
            return Err(String::new());
        } else {
            p.positional.push(a.clone());
        }
        i += 1;
    }
    let mut missing: Vec<String> = required.iter().filter(|r| !p.named.contains_key(**r)).map(|r| r.to_string()).collect();
    for name in positionals.iter().skip(p.positional.len()) {
        missing.push(name.to_string());
    }
    if !missing.is_empty() {
        return Err(format!("the following arguments are required: {}", missing.join(", ")));
    }
    if p.positional.len() > positionals.len() {
        return Err(format!("unrecognized arguments: {}", p.positional[positionals.len()..].join(" ")));
    }
    let _ = cmd;
    Ok(p)
}

fn check_choice(opt: &str, value: &str) -> Result<(), String> {
    if target_info(value).is_ok() {
        return Ok(());
    }
    let choices: Vec<String> = target_names().iter().map(|t| py_repr(t)).collect();
    Err(format!("argument {opt}: invalid choice: {} (choose from {})", py_repr(value), choices.join(", ")))
}

pub fn main(args: Vec<String>) -> u8 {
    let usage_error = |msg: &str| -> u8 {
        eprintln!("{USAGE}");
        eprintln!("cargo xtask release: error: {msg}");
        2
    };
    let Some(command) = args.first() else {
        return usage_error("the following arguments are required: command");
    };
    if command == "-h" || command == "--help" {
        println!("{USAGE}\n\n{HELP}");
        return 0;
    }
    let rest = &args[1..];
    let root = repo();
    let spec: (&[&'static str], &[&'static str], &[&str]) = match command.as_str() {
        "check-tag" => (&["--tag", "--manifest"], &["--tag"], &[]),
        "version" => (&["--manifest"], &[], &[]),
        "build" => (&["--target", "--out"], &["--target", "--out"], &[]),
        "extras" => (&["--aegisq", "--out", "--sbom-target"], &["--aegisq", "--out"], &[]),
        "sums" | "check-sums" => (&[], &[], &["dir"]),
        "check-dist" => (&["--version"], &["--version"], &["dir"]),
        "compare" => (&[], &[], &["a", "b"]),
        "notes" => (&["--version", "--changelog", "--output"], &["--version", "--output"], &[]),
        "local" => (&["--out"], &["--out"], &[]),
        other => {
            return usage_error(&format!(
                "argument command: invalid choice: {} (choose from 'check-tag', 'version', 'build', 'extras', 'sums', 'check-sums', 'check-dist', 'compare', 'notes', 'local')",
                py_repr(other)
            ))
        }
    };
    let p = match parse(command, rest, spec.0, spec.1, spec.2) {
        Ok(p) => p,
        Err(m) if m.is_empty() => {
            println!("{USAGE}\n\n{HELP}");
            return 0;
        }
        Err(m) => return usage_error(&m),
    };
    for (opt, values) in &p.named {
        if matches!(*opt, "--target" | "--sbom-target") {
            for v in values {
                if let Err(m) = check_choice(opt, v) {
                    return usage_error(&m);
                }
            }
        }
    }
    let manifest = || p.one("--manifest").map(PathBuf::from).unwrap_or_else(|| root.join("Cargo.toml"));
    let pos = |i: usize| PathBuf::from(&p.positional[i]);
    let result: R<u8> = (|| {
        match command.as_str() {
            "check-tag" => {
                let version = workspace_version(&manifest())?;
                let tag = p.one("--tag").unwrap_or_default();
                check_tag(tag, &version)?;
                println!("tag {tag} names version {version}");
            }
            "version" => println!("{}", workspace_version(&manifest())?),
            "build" => {
                build(p.one("--target").unwrap_or_default(), Path::new(p.one("--out").unwrap_or_default()), &root, None)?;
            }
            "extras" => {
                let aegisq = abspath(Path::new(p.one("--aegisq").unwrap_or_default()));
                let targets = p.named.get("--sbom-target").cloned().unwrap_or_default();
                extras(&aegisq, Path::new(p.one("--out").unwrap_or_default()), &root, None, &targets)?;
            }
            "sums" => {
                for line in write_sums(&pos(0))? {
                    print!("{line}");
                }
            }
            "check-sums" => {
                let sums = check_sums(&pos(0))?;
                println!("OK: {} files match {}", sums.len(), pos(0).join(SUMS).display());
            }
            "check-dist" => {
                let version = p.one("--version").unwrap_or_default();
                check_dist(&pos(0), version)?;
                println!("OK: {} holds the {} artefacts of {version}", pos(0).display(), expected_artefacts(version).len());
            }
            "compare" => return Ok(compare(&pos(0), &pos(1))),
            "notes" => {
                let changelog = p.one("--changelog").map(PathBuf::from).unwrap_or_else(|| root.join("CHANGELOG.md"));
                let notes = release_notes(&changelog, p.one("--version").unwrap_or_default())?;
                let out = PathBuf::from(p.one("--output").unwrap_or_default());
                fs::write(&out, notes).map_err(io_err(&out))?;
            }
            "local" => {
                let out = abspath(Path::new(p.one("--out").unwrap_or_default()));
                if out.exists() && fs::read_dir(&out).map(|mut d| d.next().is_some()).unwrap_or(true) {
                    return err(format!("{} is not empty", out.display()));
                }
                let (_, binary) = build("x86_64-unknown-linux-gnu", &out, &root, None)?;
                extras(&binary, &out, &root, None, &[])?;
                for line in write_sums(&out)? {
                    print!("{line}");
                }
                println!("OK: {} files in {} match {SUMS}", check_sums(&out)?.len(), out.display());
            }
            _ => unreachable!("checked above"),
        }
        Ok(0)
    })();
    match result {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {}", e.0);
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EPOCH: u64 = 1_765_000_000;

    fn sha(data: &[u8]) -> String {
        hex(&Sha256::digest(data))
    }

    fn write(dir: &Path, rel: &str, data: &[u8]) -> PathBuf {
        let p = dir.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, data).unwrap();
        p
    }

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    // --- targets and names ---

    #[test]
    fn the_five_release_targets() {
        assert_eq!(
            target_names(),
            [
                "aarch64-apple-darwin",
                "aarch64-unknown-linux-gnu",
                "x86_64-pc-windows-msvc",
                "x86_64-unknown-linux-gnu",
                "x86_64-unknown-linux-musl"
            ]
        );
        let full: Vec<&str> = TARGETS.iter().filter(|(_, t)| !t.pure_rust).map(|(n, _)| *n).collect();
        assert_eq!(full, ["aarch64-unknown-linux-gnu", "x86_64-unknown-linux-gnu"]);
        for (name, info) in TARGETS {
            let want = if name == "x86_64-pc-windows-msvc" { ("zip", "aegisq.exe") } else { ("tar.gz", "aegisq") };
            assert_eq!((info.archive, info.exe), want, "{name}");
        }
    }

    #[test]
    fn artefact_names() {
        assert_eq!(archive_name("1.0.0-rc.1", "x86_64-unknown-linux-gnu").unwrap(), "aegisq-1.0.0-rc.1-x86_64-unknown-linux-gnu.tar.gz");
        assert_eq!(archive_name("1.0.0", "x86_64-pc-windows-msvc").unwrap(), "aegisq-1.0.0-x86_64-pc-windows-msvc.zip");
        assert_eq!(sbom_name("1.0.0", "aarch64-apple-darwin").unwrap(), "aegisq-1.0.0-aarch64-apple-darwin.sbom.cdx.json");
        assert_eq!(self_cbom_name("1.0.0"), "aegisq-1.0.0.cbom.cdx.json");
        let e = target_info("riscv64gc-unknown-linux-gnu").unwrap_err().0;
        assert!(e.starts_with("unknown release target 'riscv64gc-unknown-linux-gnu'; known: aarch64-apple-darwin, "), "{e}");
    }

    #[test]
    fn expected_artefacts_are_the_fourteen_files_of_a_release() {
        let names = expected_artefacts("1.0.0");
        assert_eq!(names.len(), 14);
        for t in target_names() {
            assert!(names.contains(&archive_name("1.0.0", t).unwrap()));
            assert!(names.contains(&sbom_name("1.0.0", t).unwrap()));
        }
        for n in ["aegisq-1.0.0.cbom.cdx.json", "aegisq-1.0.0-schemas.tar.gz", "aegisq-1.0.0-completions.tar.gz", "aegisq-1.0.0-man.tar.gz"]
        {
            assert!(names.contains(&n.to_string()), "{n}");
        }
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted);
    }

    // --- commands it runs ---

    #[test]
    fn full_and_pure_rust_build_commands() {
        let cmd = build_command("x86_64-unknown-linux-gnu").unwrap();
        assert_eq!(cmd[..3], s(&["cargo", "auditable", "build"]));
        for a in ["--locked", "--release", "--target", "x86_64-unknown-linux-gnu", "-p", "aegisq-cli", "--bin", "aegisq"] {
            assert!(cmd.contains(&a.to_string()), "{a}");
        }
        assert!(!cmd.contains(&"--no-default-features".to_string()));
        for t in ["x86_64-unknown-linux-musl", "aarch64-apple-darwin", "x86_64-pc-windows-msvc"] {
            let cmd = build_command(t).unwrap();
            assert!(cmd.contains(&"--no-default-features".to_string()) && cmd.contains(&"--locked".to_string()), "{t}");
        }
    }

    #[test]
    fn build_environment_remaps_paths_and_pins_the_date() {
        let root = "/work/my checkout";
        let environ: BTreeMap<String, String> =
            [("PATH", "/bin"), ("CFLAGS", "-O2"), ("RUSTFLAGS", "-C target-cpu=native"), ("CARGO_BUILD_RUSTFLAGS", "x")]
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
        let env = build_env(&environ, root, "/work/my checkout/target", "/home/u/.cargo", EPOCH, "x86_64-unknown-linux-gnu").unwrap();
        assert_eq!(env["SOURCE_DATE_EPOCH"], EPOCH.to_string());
        let flags: Vec<&str> = env["CARGO_ENCODED_RUSTFLAGS"].split('\x1f').collect();
        // Encoded flags keep a path with a space in one argument; the target
        // directory sits inside the checkout, so its more specific mapping
        // comes later (rustc applies the last match).
        let pos = |f: &str| flags.iter().position(|x| *x == f).unwrap_or_else(|| panic!("{f} in {flags:?}"));
        assert!(pos("--remap-path-prefix=/work/my checkout/target=/target") > pos("--remap-path-prefix=/work/my checkout=/aegisq"));
        pos("--remap-path-prefix=/home/u/.cargo=/cargo");
        // RUSTFLAGS from the caller's environment never reaches a release build.
        assert!(!env.contains_key("RUSTFLAGS") && !env.contains_key("CARGO_BUILD_RUSTFLAGS"));
        assert!(!env["CARGO_ENCODED_RUSTFLAGS"].contains("target-cpu=native"));
        // C code (tree-sitter, AWS-LC) gets the same remapping, after the caller's flags.
        assert!(env["CFLAGS"].starts_with("-O2 "), "{}", env["CFLAGS"]);
        assert!(env["CFLAGS"].contains("-ffile-prefix-map=/home/u/.cargo=/cargo"));
        assert!(env["CXXFLAGS"].starts_with("-ffile-prefix-map="));
        assert_eq!(env["PATH"], "/bin");
        let pure = build_env(&BTreeMap::new(), "/w", "/w/target", "/c", EPOCH, "x86_64-pc-windows-msvc").unwrap();
        assert!(!pure.contains_key("CFLAGS") && !pure.contains_key("CXXFLAGS"));
    }

    #[test]
    fn the_variables_cargo_run_sets_for_xtask_are_not_passed_on() {
        for v in
            ["CARGO_PKG_NAME", "CARGO_PKG_VERSION", "CARGO_MANIFEST_DIR", "CARGO_BIN_NAME", "CARGO_CRATE_NAME", "CARGO_PRIMARY_PACKAGE"]
        {
            assert!(is_cargo_run_var(v), "{v}");
        }
        for v in ["CARGO", "CARGO_HOME", "CARGO_TARGET_DIR", "PATH", "RUSTUP_TOOLCHAIN"] {
            assert!(!is_cargo_run_var(v), "{v}");
        }
        assert!(base_env().keys().all(|k| !is_cargo_run_var(k)));
    }

    #[test]
    fn sbom_and_self_cbom_commands() {
        let cmd = sbom_command(Path::new("/w"), "x86_64-unknown-linux-musl").unwrap();
        assert_eq!(cmd[..2], s(&["cargo", "cyclonedx"]));
        for a in [
            "--spec-version",
            "1.6",
            "--target",
            "x86_64-unknown-linux-musl",
            "--no-default-features",
            "-f",
            "json",
            "/w/crates/aegisq-cli/Cargo.toml",
        ] {
            assert!(cmd.contains(&a.to_string()), "{a}");
        }
        assert!(!sbom_command(Path::new("/w"), "aarch64-unknown-linux-gnu").unwrap().contains(&"--no-default-features".to_string()));
        let cmd = self_cbom_command("/bin/aegisq", "/src", "/out/x.cdx.json", "/out/x.json");
        assert_eq!(cmd[..3], s(&["/bin/aegisq", "scan", "/src"]));
        assert!(cmd.contains(&"--reproducible".to_string()));
        let excluded: Vec<&str> = cmd.windows(2).filter(|w| w[0] == "--exclude").map(|w| w[1].as_str()).collect();
        for g in ["examples/**", "tests/**", "**/tests/**", "fuzz/**", "docs/**", "tools/**", "scripts/**"] {
            assert!(excluded.contains(&g), "{g}");
        }
        assert!(!excluded.contains(&"crates/**"));
    }

    #[test]
    fn release_schemas_are_picked_by_name() {
        for ok in ["aegisq-report.v1.schema.json", "aegisq-policy-rules.v12.schema.json"] {
            assert!(is_release_schema(ok), "{ok}");
        }
        for bad in [
            "aegisq-.v1.schema.json",
            "aegisq-Report.v1.schema.json",
            "aegisq-report.v.schema.json",
            "aegisq-report.schema.json",
            "other.v1.schema.json",
            "aegisq-report.v1x.schema.json",
        ] {
            assert!(!is_release_schema(bad), "{bad}");
        }
    }

    // --- version, tag, epoch ---

    #[test]
    fn workspace_version_and_tags() {
        let t = TempDir::new("release-version");
        let p = write(&t.0, "Cargo.toml", b"[workspace]\nmembers = []\n\n[workspace.package]\nversion = \"1.0.0-rc.1\"\n");
        assert_eq!(workspace_version(&p).unwrap(), "1.0.0-rc.1");
        let v = workspace_version(&repo().join("Cargo.toml")).unwrap();
        assert!(v.split('.').next().unwrap().bytes().all(|b| b.is_ascii_digit()), "{v}");
        let p = write(&t.0, "Cargo.toml", b"[workspace]\nmembers = []\n");
        assert!(workspace_version(&p).unwrap_err().0.ends_with("has no [workspace.package] version"));
        check_tag("v1.0.0-rc.1", "1.0.0-rc.1").unwrap();
        check_tag("v0.9.0", "0.9.0").unwrap();
        for (tag, version) in [
            ("v1.0.0", "1.0.0-rc.1"),
            ("1.0.0", "1.0.0"),
            ("v1.0.0 ", "1.0.0"),
            ("refs/tags/v1.0.0", "1.0.0"),
            ("v0.9.0-dev", "0.9.0-dev"),
            ("v1.0", "1.0"),
            ("v1.0.0-", "1.0.0-"),
            ("v1.0.0-rc_1", "1.0.0-rc_1"),
        ] {
            assert!(check_tag(tag, version).is_err(), "{tag} {version}");
        }
        assert_eq!(check_tag("v0.9.1", "0.9.0").unwrap_err().0, "tag v0.9.1 does not match the workspace version 0.9.0 (expected v0.9.0)");
        assert_eq!(check_tag("1.0.0", "1.0.0").unwrap_err().0, "tag '1.0.0' is not v<major>.<minor>.<patch>[-<pre-release>]");
        assert!(check_tag("v0.9.0-rc.dev", "0.9.0-rc.dev").unwrap_err().0.contains("development version"));
        check_tag("v0.9.0-devel", "0.9.0-devel").unwrap();
    }

    #[test]
    fn epoch_from_the_environment_must_be_a_number() {
        assert_eq!(source_date_epoch(Some("1765000000"), Path::new(".")).unwrap(), EPOCH);
        for bad in ["", "-1", "1e9", "12a", " 5", "1234567890123"] {
            let e = source_date_epoch(Some(bad), Path::new(".")).unwrap_err().0;
            assert_eq!(e, format!("SOURCE_DATE_EPOCH must be a whole number of seconds, got {}", py_repr(bad)));
        }
    }

    #[test]
    fn command_line_exit_codes() {
        let t = TempDir::new("release-cli");
        let cargo = path_str(&write(&t.0, "Cargo.toml", b"[workspace.package]\nversion = \"0.9.0\"\n"));
        assert_eq!(main(s(&["check-tag", "--tag", "v0.9.0", "--manifest", &cargo])), 0);
        assert_eq!(main(s(&["check-tag", "--tag", "v0.9.1", "--manifest", &cargo])), 1);
        assert_eq!(main(s(&["version", "--manifest", &cargo])), 0);
        assert_eq!(main(s(&["check-tag"])), 2);
        assert_eq!(main(s(&["build", "--target", "riscv64gc-unknown-linux-gnu", "--out", "x"])), 2);
        assert_eq!(main(s(&["extras", "--aegisq", "a", "--out", "b", "--sbom-target", "nope"])), 2);
        assert_eq!(main(s(&["sums"])), 2);
        assert_eq!(main(s(&["sums", "a", "b"])), 2);
        assert_eq!(main(s(&["publish"])), 2);
        assert_eq!(main(s(&["version", "--bogus", "1"])), 2);
        assert_eq!(main(vec![]), 2);
    }

    // --- archives ---

    fn stage(t: &TempDir) -> (PathBuf, PathBuf) {
        let binary = write(&t.0, "bin/aegisq", b"\x7fELF fake binary");
        for name in PACKAGED_DOCS {
            write(&t.0, &format!("src/{name}"), format!("{name} text\n").as_bytes());
        }
        (binary, t.0.join("src"))
    }

    fn gunzip(path: &Path) -> Vec<u8> {
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(fs::File::open(path).unwrap()).read_to_end(&mut out).unwrap();
        out
    }

    #[test]
    fn the_tar_stream_is_the_one_pythons_tarfile_wrote() {
        // Digests of the uncompressed streams scripts/release.py's
        // _write_tar_gz made for these entries (Python 3, tarfile USTAR).
        let t = TempDir::new("release-golden");
        let (binary, src) = stage(&t);
        let out = t.0.join("a.tar.gz");
        package(&binary, &src, &out, "aegisq-1.0.0-x86_64-unknown-linux-gnu", "tar.gz", "aegisq", EPOCH).unwrap();
        let raw = gunzip(&out);
        assert_eq!(raw.len(), 10240);
        assert_eq!(sha(&raw), "57abb7b016b0103940a56e851b29e9f104c1abe0128cb12276f509b6292e1472");
        // A name over 100 bytes goes to the ustar prefix field.
        let long = format!("{}/{}/file.txt", "p".repeat(60), "q".repeat(70));
        let mut entries = vec![
            Entry { name: "x".into(), data: None, mode: 0o755 },
            Entry { name: long, data: Some(b"long".to_vec()), mode: 0o644 },
            Entry { name: "x/a".into(), data: None, mode: 0o755 },
            Entry { name: "x/a/b.1".into(), data: Some(Vec::new()), mode: 0o644 },
        ];
        let raw = tar_bytes(&mut entries, EPOCH).unwrap();
        assert_eq!(sha(&raw), "34ce8aa32f01696feab06eaeb6bb588c77268ac8cda05d7c2ee87fcdaca58f17");
        // gzip header: no file name, mtime zero, best compression, OS unknown.
        assert_eq!(fs::read(&out).unwrap()[..10], [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 2, 0xff]);
    }

    #[test]
    fn tarball_layout_and_metadata() {
        let t = TempDir::new("release-tar");
        let (binary, src) = stage(&t);
        let out = t.0.join("a.tar.gz");
        let d = "aegisq-1.0.0-x86_64-unknown-linux-gnu";
        package(&binary, &src, &out, d, "tar.gz", "aegisq", EPOCH).unwrap();
        let raw = gunzip(&out);
        let mut ar = tar::Archive::new(raw.as_slice());
        let mut names = Vec::new();
        for e in ar.entries().unwrap() {
            let mut e = e.unwrap();
            let h = e.header().clone();
            let name = e.path().unwrap().to_string_lossy().trim_end_matches('/').to_string();
            assert_eq!((h.uid().unwrap(), h.gid().unwrap(), h.mtime().unwrap()), (0, 0, EPOCH), "{name}");
            assert_eq!((h.username().unwrap(), h.groupname().unwrap()), (Some(""), Some("")), "{name}");
            let want = if name == d || name.ends_with("/aegisq") { 0o755 } else { 0o644 };
            assert_eq!(h.mode().unwrap(), want, "{name}");
            assert!(h.entry_type().is_file() || h.entry_type().is_dir());
            if name.ends_with("/aegisq") {
                let mut data = Vec::new();
                e.read_to_end(&mut data).unwrap();
                assert_eq!(data, b"\x7fELF fake binary");
            }
            names.push(name);
        }
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted);
        assert!(names.contains(&format!("{d}/aegisq")));
        for doc in PACKAGED_DOCS {
            assert!(names.contains(&format!("{d}/{doc}")), "{doc}");
        }
    }

    #[test]
    fn packaging_is_byte_for_byte_repeatable() {
        let t = TempDir::new("release-repeat");
        let (binary, src) = stage(&t);
        for (archive, exe) in [("tar.gz", "aegisq"), ("zip", "aegisq.exe")] {
            let (a, b) = (t.0.join(format!("a.{archive}")), t.0.join(format!("b.{archive}")));
            package(&binary, &src, &a, "aegisq-x", archive, exe, EPOCH).unwrap();
            fs::write(&binary, b"\x7fELF fake binary").unwrap(); // a new mtime
            package(&binary, &src, &b, "aegisq-x", archive, exe, EPOCH).unwrap();
            assert_eq!(fs::read(&a).unwrap(), fs::read(&b).unwrap(), "{archive}");
        }
        assert!(package(&binary, &src, &t.0.join("c"), "x", "7z", "aegisq", EPOCH).is_err());
        assert!(package(&t.0.join("nope"), &src, &t.0.join("c"), "x", "zip", "aegisq", EPOCH)
            .unwrap_err()
            .0
            .ends_with("is not a regular file"));
    }

    #[test]
    fn zip_layout_and_attributes() {
        let t = TempDir::new("release-zip");
        let (binary, src) = stage(&t);
        let out = t.0.join("a.zip");
        let d = "aegisq-1.0.0-x86_64-pc-windows-msvc";
        package(&binary, &src, &out, d, "zip", "aegisq.exe", EPOCH).unwrap();
        let mut zf = zip::ZipArchive::new(fs::File::open(&out).unwrap()).unwrap();
        let names: Vec<String> = zf.file_names().map(|n| n.unwrap().into_owned()).collect();
        let mut by_index = Vec::new();
        for i in 0..zf.len() {
            let mut f = zf.by_index(i).unwrap();
            let name = f.name().unwrap().into_owned();
            let unix = f.unix_mode().unwrap();
            let lm = f.last_modified().unwrap();
            // 2025-12-06 05:46:40 UTC, to zip's two-second steps.
            assert_eq!((lm.year(), lm.month(), lm.day(), lm.hour(), lm.minute(), lm.second()), (2025, 12, 6, 5, 46, 40), "{name}");
            if name.ends_with('/') {
                assert_eq!(unix, 0o040755, "{name}");
                assert_eq!(f.compression(), zip::CompressionMethod::Stored);
            } else {
                assert_eq!(unix, if name.ends_with(".exe") { 0o100755 } else { 0o100644 }, "{name}");
                assert_eq!(f.compression(), zip::CompressionMethod::Deflated);
                let mut data = Vec::new();
                f.read_to_end(&mut data).unwrap();
                if name.ends_with(".exe") {
                    assert_eq!(data, b"\x7fELF fake binary");
                }
            }
            by_index.push(name);
        }
        assert_eq!(names.len(), 6);
        let mut sorted = by_index.clone();
        sorted.sort();
        assert_eq!(by_index, sorted);
        assert_eq!(by_index[0], format!("{d}/"));
        assert!(by_index.contains(&format!("{d}/aegisq.exe")));
        // Version made by: Unix (3), whatever the host.
        let raw = fs::read(&out).unwrap();
        let cd = raw.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        assert_eq!(raw[cd + 5], 3);
    }

    #[test]
    fn zip_times_start_in_1980() {
        let t = TempDir::new("release-zip-1980");
        let (binary, src) = stage(&t);
        let out = t.0.join("a.zip");
        package(&binary, &src, &out, "x", "zip", "aegisq.exe", 0).unwrap();
        let mut zf = zip::ZipArchive::new(fs::File::open(&out).unwrap()).unwrap();
        let lm = zf.by_index(0).unwrap().last_modified().unwrap();
        assert_eq!((lm.year(), lm.month(), lm.day(), lm.hour(), lm.minute(), lm.second()), (1980, 1, 1, 0, 0, 0));
    }

    #[test]
    fn tree_tarballs() {
        let t = TempDir::new("release-tree");
        write(&t.0, "tree/b.json", b"{}");
        write(&t.0, "tree/a/c.1", b"page");
        let out = t.0.join("t.tar.gz");
        tar_tree(&t.0.join("tree"), &out, "aegisq-1.0.0-man", EPOCH).unwrap();
        let raw = gunzip(&out);
        let mut ar = tar::Archive::new(raw.as_slice());
        let all: Vec<(String, bool)> = ar
            .entries()
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                (e.path().unwrap().to_string_lossy().into_owned(), e.header().entry_type().is_dir())
            })
            .collect();
        assert_eq!(
            all,
            [
                ("aegisq-1.0.0-man/".to_string(), true),
                ("aegisq-1.0.0-man/a/".to_string(), true),
                ("aegisq-1.0.0-man/a/c.1".to_string(), false),
                ("aegisq-1.0.0-man/b.json".to_string(), false)
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn tree_tarballs_refuse_symbolic_links() {
        let t = TempDir::new("release-tree-link");
        write(&t.0, "tree/a", b"x");
        std::os::unix::fs::symlink("/etc/passwd", t.0.join("tree/link")).unwrap();
        let e = tar_tree(&t.0.join("tree"), &t.0.join("t.tar.gz"), "x", EPOCH).unwrap_err().0;
        assert!(e.ends_with("link is not a regular file"), "{e}");
        fs::remove_file(t.0.join("tree/link")).unwrap();
        fs::create_dir(t.0.join("real")).unwrap();
        std::os::unix::fs::symlink(t.0.join("real"), t.0.join("tree/dir")).unwrap();
        let e = tar_tree(&t.0.join("tree"), &t.0.join("t.tar.gz"), "x", EPOCH).unwrap_err().0;
        assert!(e.ends_with("dir is a symbolic link"), "{e}");
    }

    // --- SHA256SUMS, dist, compare ---

    fn dist(t: &TempDir) -> PathBuf {
        let d = t.0.join("dist");
        for (name, data) in [("b.tar.gz", &b"bbb"[..]), ("a.zip", b"aaa"), ("x.cdx.json", b"{}")] {
            write(&d, name, data);
        }
        d
    }

    #[test]
    fn sums_are_sorted_and_sha256sum_compatible() {
        let t = TempDir::new("release-sums");
        let d = dist(&t);
        write_sums(&d).unwrap();
        let text = fs::read_to_string(d.join(SUMS)).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let names: Vec<&str> = lines.iter().map(|l| l.split("  ").nth(1).unwrap()).collect();
        assert_eq!(names, ["a.zip", "b.tar.gz", "x.cdx.json"]);
        assert_eq!(lines[0], format!("{}  a.zip", sha(b"aaa")));
        assert_eq!(check_sums(&d).unwrap().len(), 3);
    }

    #[test]
    fn tampered_missing_and_unlisted_files_fail() {
        let t = TempDir::new("release-tamper");
        let d = dist(&t);
        write_sums(&d).unwrap();
        fs::write(d.join("a.zip"), b"tampered").unwrap();
        assert_eq!(check_sums(&d).unwrap_err().0, "a.zip: SHA-256 differs from SHA256SUMS");
        write_sums(&d).unwrap();
        fs::remove_file(d.join("b.tar.gz")).unwrap();
        assert_eq!(check_sums(&d).unwrap_err().0, "b.tar.gz: listed in SHA256SUMS but missing");
        write_sums(&d).unwrap();
        fs::write(d.join("extra.bin"), b"not listed").unwrap();
        assert_eq!(check_sums(&d).unwrap_err().0, "extra.bin: not listed in SHA256SUMS");
    }

    #[test]
    fn malformed_sums_fail_cleanly() {
        let t = TempDir::new("release-malformed");
        let d = dist(&t);
        let zeros = "0".repeat(64);
        for text in [
            "nonsense\n".to_string(),
            "abc  a.zip\n".into(),
            format!("{zeros}  ../a.zip\n"),
            format!("{zeros} a.zip\n"),
            format!("{zeros}  a\\b\n"),
            format!("{zeros}  SHA256SUMS\n"),
            format!("{}  a.zip\n", "A".repeat(64)),
            "".into(),
        ] {
            fs::write(d.join(SUMS), &text).unwrap();
            assert!(check_sums(&d).is_err(), "{text:?}");
        }
        fs::write(d.join(SUMS), b"\x00\xff").unwrap();
        assert!(check_sums(&d).unwrap_err().0.starts_with("cannot read "));
        fs::write(d.join(SUMS), "nonsense\n").unwrap();
        assert_eq!(check_sums(&d).unwrap_err().0, "SHA256SUMS line 1 is not `<sha256>  <file name>`: 'nonsense'");
        fs::write(d.join(SUMS), "").unwrap();
        assert_eq!(check_sums(&d).unwrap_err().0, "SHA256SUMS is empty");
        // A form feed ends a line for Python's splitlines too.
        fs::write(d.join(SUMS), format!("{}  a.zip\x0c{zeros}  b\n", sha(b"aaa"))).unwrap();
        assert_eq!(read_sums(&d).unwrap().len(), 2);
        write_sums(&d).unwrap();
        let mut text = fs::read_to_string(d.join(SUMS)).unwrap();
        text.push_str(&format!("{}  a.zip\n", sha(b"aaa")));
        fs::write(d.join(SUMS), text).unwrap();
        assert_eq!(check_sums(&d).unwrap_err().0, "SHA256SUMS lists a.zip twice");
    }

    #[test]
    fn subdirectories_and_empty_directories_are_refused() {
        let t = TempDir::new("release-subdir");
        let d = dist(&t);
        fs::create_dir(d.join("nested")).unwrap();
        assert!(write_sums(&d).unwrap_err().0.ends_with("nested is not a regular file; release directories hold artefacts only"));
        let empty = t.0.join("empty");
        fs::create_dir(&empty).unwrap();
        assert!(write_sums(&empty).unwrap_err().0.ends_with("holds no artefacts"));
    }

    #[test]
    fn sums_commands() {
        let t = TempDir::new("release-sums-cli");
        let d = path_str(&dist(&t));
        assert_eq!(main(s(&["sums", &d])), 0);
        assert_eq!(main(s(&["check-sums", &d])), 0);
        fs::write(Path::new(&d).join("x.cdx.json"), b"[]").unwrap();
        assert_eq!(main(s(&["check-sums", &d])), 1);
    }

    #[test]
    fn dist_must_hold_exactly_the_release() {
        let t = TempDir::new("release-dist");
        let fill = |skip: &str, extra: &[&str]| -> PathBuf {
            let d = t.0.join(format!("dist-{}", extra.len() + skip.len()));
            for name in expected_artefacts("1.0.0").iter().map(String::as_str).chain(extra.iter().copied()) {
                if name != skip {
                    write(&d, name, name.as_bytes());
                }
            }
            d
        };
        let d = fill("", &[]);
        check_dist(&d, "1.0.0").unwrap();
        write_sums(&d).unwrap();
        check_dist(&d, "1.0.0").unwrap();
        assert_eq!(main(s(&["check-dist", "--version", "1.0.0", &path_str(&d)])), 0);
        let d = fill(&archive_name("1.0.0", "aarch64-apple-darwin").unwrap(), &[]);
        assert!(check_dist(&d, "1.0.0").unwrap_err().0.ends_with(": missing aegisq-1.0.0-aarch64-apple-darwin.tar.gz"));
        let d = fill("", &["stray.txt"]);
        assert!(check_dist(&d, "1.0.0").unwrap_err().0.ends_with(": unexpected stray.txt"));
        assert_eq!(main(s(&["check-dist", "--version", "1.0.0", &path_str(&d)])), 1);
    }

    #[test]
    fn compare_two_builds() {
        let t = TempDir::new("release-compare");
        let a = path_str(&write(&t.0, "a/aegisq.tar.gz", b"same"));
        let b = path_str(&write(&t.0, "b/aegisq.tar.gz", b"same"));
        let c = path_str(&write(&t.0, "c/aegisq.tar.gz", b"different"));
        assert_eq!(main(s(&["compare", &a, &b])), 0);
        assert_eq!(main(s(&["compare", &a, &c])), 1);
        assert_eq!(main(s(&["compare", &path_str(&t.0.join("nope")), &a])), 2);
    }

    // --- SBOM paths, lockfile ---

    #[test]
    fn build_paths_are_removed_from_the_sbom() {
        let root = "/home/runner/work/aegisq/aegisq-src";
        let text = format!(
            r#"{{"metadata": {{"component": {{"bom-ref": "path+file://{root}/crates/aegisq-cli#1.0.0"}}}}, "x": "{root}\\crates", "n": 1, "é": ["{root}"]}}"#
        );
        let cleaned = strip_build_paths(&text, &[(root.into(), REMAP_ROOT.into())]).unwrap();
        assert!(!cleaned.contains(root));
        assert!(cleaned.contains("path+file:///aegisq/crates/aegisq-cli#1.0.0"));
        // json.dumps(indent=2, ensure_ascii=False) and a final newline.
        assert_eq!(
            cleaned,
            "{\n  \"metadata\": {\n    \"component\": {\n      \"bom-ref\": \"path+file:///aegisq/crates/aegisq-cli#1.0.0\"\n    }\n  },\n  \"x\": \"/aegisq\\\\crates\",\n  \"n\": 1,\n  \"é\": [\n    \"/aegisq\"\n  ]\n}\n"
        );
    }

    #[test]
    fn cargo_home_gets_its_own_replacement() {
        let text = r#"{"src": "/root/.cargo/registry/src/x", "crate": "/w/src/crates/a"}"#;
        let cleaned =
            strip_build_paths(text, &[("/w/src".into(), REMAP_ROOT.into()), ("/root/.cargo".into(), REMAP_CARGO.into())]).unwrap();
        assert_eq!(cleaned, "{\n  \"src\": \"/cargo/registry/src/x\",\n  \"crate\": \"/aegisq/crates/a\"\n}\n");
    }

    #[test]
    fn windows_style_root_is_removed_too() {
        let root = r"D:\a\q\aegisq-src";
        let text = r#"{"ref": "path+file:///D:/a/q/aegisq-src/crates/aegisq-cli#1.0.0", "p": "D:\\a\\q\\aegisq-src\\crates"}"#;
        let cleaned = strip_build_paths(text, &[(root.into(), REMAP_ROOT.into())]).unwrap();
        assert!(!cleaned.contains("aegisq-src"), "{cleaned}");
        assert!(cleaned.contains("path+file:///aegisq/crates/aegisq-cli#1.0.0"), "{cleaned}");
        assert_eq!(path_forms(root), ["/D:/a/q/aegisq-src", "D:/a/q/aegisq-src", r"D:\a\q\aegisq-src"]);
    }

    #[test]
    fn keys_that_clean_to_the_same_name_merge_as_in_python() {
        let text = r#"{"/w/a": 1, "b": 2, "/aegisq/a": 3}"#;
        let cleaned = strip_build_paths(text, &[("/w".into(), REMAP_ROOT.into())]).unwrap();
        assert_eq!(cleaned, "{\n  \"/aegisq/a\": 3,\n  \"b\": 2\n}\n");
        assert!(strip_build_paths("not json", &[("/w".into(), REMAP_ROOT.into())]).is_err());
    }

    #[test]
    fn lockfile_change_is_refused() {
        let t = TempDir::new("release-lock");
        let lock = write(&t.0, "Cargo.lock", b"version = 4\n");
        let before = file_sha256(&lock).unwrap();
        check_unchanged(&lock, &before).unwrap();
        write(&t.0, "Cargo.lock", b"version = 4\n# changed\n");
        assert_eq!(
            check_unchanged(&lock, &before).unwrap_err().0,
            "Cargo.lock changed during the build; release builds use the committed lockfile"
        );
    }

    // --- notes ---

    const CHANGELOG: &str = "# Changelog\n\n## [Unreleased]\n\nnext\n\n## [1.0.0-rc.1] - 2027-01-02\n\nThe candidate.\n\n### Added\n\n- a\n\n## [0.9.0] - 2026-12-20\n\nold\n";

    #[test]
    fn the_version_section_is_extracted() {
        let t = TempDir::new("release-notes");
        let p = write(&t.0, "CHANGELOG.md", CHANGELOG.as_bytes());
        let notes = release_notes(&p, "1.0.0-rc.1").unwrap();
        assert_eq!(notes, format!("The candidate.\n\n### Added\n\n- a\n{NOTES_FOOTER}"));
        assert_eq!(release_notes(&p, "0.9.0").unwrap(), format!("old\n{NOTES_FOOTER}"));
        for missing in ["1.0.0", "1.0.0-rc"] {
            assert!(release_notes(&p, missing)
                .unwrap_err()
                .0
                .ends_with(&format!("has no `## [{missing}]` section; finalise the CHANGELOG before tagging")));
        }
        // An empty section, or a heading not at the start of a line, is no section.
        let p = write(&t.0, "C2.md", b"x ## [2.0.0]\n\n## [2.0.0] - d\n\n## [1.0.0]\nz\n");
        assert!(release_notes(&p, "2.0.0").is_err());
        let p = write(&t.0, "C3.md", b"## [3.0.0] - d\nbody\n## not a level-2 at the end");
        assert_eq!(release_notes(&p, "3.0.0").unwrap(), format!("body\n{NOTES_FOOTER}"));
        let out = t.0.join("notes.md");
        let code = main(s(&["notes", "--version", "3.0.0", "--changelog", &path_str(&p), "--output", &path_str(&out)]));
        assert_eq!(code, 0);
        assert_eq!(fs::read_to_string(&out).unwrap(), format!("body\n{NOTES_FOOTER}"));
    }

    // --- helpers ---

    #[test]
    fn python_helpers() {
        assert_eq!(py_splitlines("a\r\nb\rc\nd\x0ce\u{2028}f"), ["a", "b", "c", "d", "e", "f"]);
        assert_eq!(py_splitlines("a\n\nb\n"), ["a", "", "b"]);
        assert!(py_splitlines("").is_empty());
        assert_eq!(py_repr("a'b"), "\"a'b\"");
        assert_eq!(py_repr("a'\"\n\x01\\"), "'a\\'\"\\n\\x01\\\\'");
        assert_eq!(abspath(Path::new("/a/b/../c/./d")), PathBuf::from("/a/c/d"));
    }

    // --- wording, offline ---

    #[test]
    fn no_claims_in_the_release_text_and_nothing_is_fetched() {
        let notes = NOTES_FOOTER.to_lowercase();
        for word in ["quantum-safe", "compliant", "fips validated", "certified", "audited"] {
            assert!(!notes.contains(word), "{word}");
        }
        let src = fs::read_to_string(repo().join("xtask/src/release.rs")).unwrap();
        let code = src.split("#[cfg(test)]").next().unwrap();
        assert!(!code.to_lowercase().contains("quantum-safe"));
        for banned in ["fetch::", "https_get", "\"curl\"", "TcpStream", "UdpSocket"] {
            assert!(!code.contains(banned), "{banned}");
        }
    }
}
