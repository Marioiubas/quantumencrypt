//! `cargo xtask corpus`: fetch the labelled corpus pinned in
//! tests/corpus/MANIFEST.toml into a cache (formerly scripts/corpus.py).
//!
//! ```text
//! cargo xtask corpus [--manifest M] fetch [--cache DIR] [--mirror DIR] [--only ID ...]
//! cargo xtask corpus [--manifest M] check            # the manifest alone, offline
//! cargo xtask corpus [--manifest M] path ID [--cache DIR]   # print the directory to scan
//! ```
//!
//! Each manifest entry pins a source archive of a public repository or
//! package by URL and SHA-256. `fetch` downloads it (or copies it from
//! --mirror, a directory of archives named like the URL's last path segment),
//! refuses it before extraction when its SHA-256 differs from the manifest,
//! and extracts it into <cache>/<id>/tree. Extraction is bounded and refuses
//! absolute paths, `..`, backslashes, links and device files, so a hostile
//! archive fails with an error rather than writing outside the cache. A stamp
//! records the archive's SHA-256 and a digest of the extracted tree; the
//! corpus gates (`corpus-eval`, `corpus-eval-ai`) refuse a tree whose stamp
//! does not match, so an edited checkout is never evaluated. Stamps and tree
//! digests are the ones scripts/corpus.py wrote, so its caches stay valid.
//!
//! The cache defaults to $AEGISQ_CORPUS_CACHE or ~/.cache/aegisq/corpus. Only
//! this command touches the network (through xtask's fetch module); `aegisq
//! scan` never does.
//!
//! Exit status: 0 done; 2 on any manifest, archive, cache or usage error.

use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::common::{hex, read_capped, repo};
use crate::fetch::https_get;
use crate::pyjson::{self, Style, DEFAULT, J};

const USAGE: &str = "usage: cargo xtask corpus [--manifest MANIFEST] fetch [--cache DIR] [--mirror DIR] [--only ID...]
       cargo xtask corpus [--manifest MANIFEST] check
       cargo xtask corpus [--manifest MANIFEST] path ID [--cache DIR]";

/// Bounds on what one archive may hold. A corpus entry that needs more is the
/// wrong entry: pick a smaller repository or package.
#[derive(Clone, Copy)]
pub struct Limits {
    pub archive_bytes: u64,
    pub total_bytes: u64,
    pub file_bytes: u64,
    pub members: u64,
}

pub const LIMITS: Limits =
    Limits { archive_bytes: 64 * 1024 * 1024, total_bytes: 256 * 1024 * 1024, file_bytes: 32 * 1024 * 1024, members: 20000 };
const MAX_MANIFEST: u64 = 4 * 1024 * 1024;

const LANGUAGES: [&str; 8] = ["c", "csharp", "go", "java", "javascript", "python", "rust", "typescript"];
/// `train` is the development split. `calibration` is for choosing
/// thresholds; like `holdout`, its misses are not listed to rule writers.
const SPLITS: [&str; 3] = ["calibration", "holdout", "train"];
const FORMATS: [&str; 2] = ["tar.gz", "zip"];
const REQUIRED: [&str; 10] = ["id", "language", "split", "url", "sha256", "format", "root", "upstream", "version", "license"];
const OPTIONAL: [&str; 3] = ["commit", "path_in_vcs", "note"];
/// The default; a manifest may declare holdout_fraction.
const HOLDOUT_FRACTION: f64 = 0.2;
const MAX_HOLDOUT_FRACTION: f64 = 0.6;

/// A manifest, label file, archive or cache problem, reported without a
/// backtrace (exit 2).
pub type CResult<T> = Result<T, String>;

pub fn default_manifest() -> PathBuf {
    repo().join("tests/corpus/MANIFEST.toml")
}

pub fn default_cache() -> PathBuf {
    match std::env::var_os("AEGISQ_CORPUS_CACHE").filter(|v| !v.is_empty()) {
        Some(v) => PathBuf::from(v),
        None => {
            let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("~"));
            home.join(".cache/aegisq/corpus")
        }
    }
}

/// A Python-style repr of a string: 'x'.
pub fn py_repr(s: &str) -> String {
    if s.contains('\'') && !s.contains('"') {
        format!("\"{s}\"")
    } else {
        format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'"))
    }
}

/// A Python-style repr of a sorted list of strings: ['a', 'b'].
pub fn py_list(items: impl IntoIterator<Item = impl AsRef<str>>) -> String {
    let v: Vec<String> = items.into_iter().map(|s| py_repr(s.as_ref())).collect();
    format!("[{}]", v.join(", "))
}

/// A relative path with `/` separators that stays inside its directory.
pub fn safe_relpath(p: &str, what: &str) -> CResult<String> {
    if p.is_empty() {
        return Err(format!("{what}: empty path"));
    }
    let drive = p.len() >= 2 && p.as_bytes()[0].is_ascii_alphabetic() && p.as_bytes()[1] == b':';
    if p.contains('\\') || p.contains('\0') || p.starts_with('/') || drive {
        return Err(format!("{what}: {} is not a relative path with / separators", py_repr(p)));
    }
    let parts: Vec<&str> = p.split('/').filter(|x| !x.is_empty() && *x != ".").collect();
    if parts.is_empty() || parts.contains(&"..") {
        return Err(format!("{what}: {} leaves its directory", py_repr(p)));
    }
    Ok(parts.join("/"))
}

#[derive(Clone, Debug)]
pub struct Repo {
    pub id: String,
    pub split: String,
    pub url: String,
    pub sha256: String,
    pub format: String,
    pub root: String,
}

pub struct Manifest {
    pub path: PathBuf,
    pub repos: Vec<Repo>,
}

impl Manifest {
    pub fn by_id(&self, id: &str) -> Option<&Repo> {
        self.repos.iter().find(|r| r.id == id)
    }
}

fn is_hex_lower(s: &str, lens: &[usize]) -> bool {
    lens.contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `https://[^\s/]+/\S*`, the whole string.
fn https_url(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("https://") else { return false };
    let Some(slash) = rest.find('/') else { return false };
    slash > 0 && !rest.chars().any(char::is_whitespace)
}

/// `[a-z0-9][a-z0-9-]{0,63}`, the whole string.
fn valid_id(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

pub fn load_toml(path: &Path, limit: u64) -> CResult<toml::Table> {
    let raw = read_capped(path, limit)?;
    let text = String::from_utf8(raw).map_err(|e| format!("{}: {e}", path.display()))?;
    text.parse::<toml::Table>().map_err(|e| format!("{}: {}", path.display(), e.to_string().trim_end()))
}

pub fn load_manifest(path: &Path) -> CResult<Manifest> {
    let p = path.display();
    let doc = load_toml(path, MAX_MANIFEST)?;
    if doc.get("schema_version").and_then(toml::Value::as_integer) != Some(1) {
        return Err(format!("{p}: schema_version must be 1"));
    }
    let unknown: BTreeSet<&String> = doc.keys().filter(|k| !["schema_version", "repo", "holdout_fraction"].contains(&k.as_str())).collect();
    if !unknown.is_empty() {
        return Err(format!("{p}: unknown keys {}", py_list(&unknown)));
    }
    // A manifest may hold out more than the default fifth (never less), e.g.
    // the AI corpus, whose application packages with call sites are all held out.
    let fraction = match doc.get("holdout_fraction") {
        None => Some(HOLDOUT_FRACTION),
        Some(toml::Value::Float(f)) => Some(*f),
        Some(_) => None,
    };
    let Some(fraction) = fraction.filter(|f| (HOLDOUT_FRACTION..=MAX_HOLDOUT_FRACTION).contains(f)) else {
        return Err(format!("{p}: holdout_fraction must be a decimal from {HOLDOUT_FRACTION} to {MAX_HOLDOUT_FRACTION}"));
    };
    let repos = match doc.get("repo") {
        Some(toml::Value::Array(a)) if !a.is_empty() => a,
        _ => return Err(format!("{p}: no [[repo]] entries")),
    };
    let mut out: Vec<Repo> = Vec::new();
    for (i, r) in repos.iter().enumerate() {
        let where_ = format!("{p}: repo #{}", i + 1);
        let Some(r) = r.as_table() else { return Err(format!("{where_}: not a table")) };
        let missing: BTreeSet<&str> = REQUIRED.iter().copied().filter(|k| !r.contains_key(*k)).collect();
        let extra: BTreeSet<&String> = r.keys().filter(|k| !REQUIRED.contains(&k.as_str()) && !OPTIONAL.contains(&k.as_str())).collect();
        if !missing.is_empty() {
            return Err(format!("{where_}: missing {}", py_list(&missing)));
        }
        if !extra.is_empty() {
            return Err(format!("{where_}: unknown keys {}", py_list(&extra)));
        }
        for (k, v) in r {
            if !v.is_str() {
                return Err(format!("{where_}: {k} must be a string"));
            }
        }
        let s = |k: &str| r.get(k).and_then(toml::Value::as_str).unwrap_or("").to_string();
        let rid = s("id");
        let where_ = format!("{p}: repo {}", py_repr(&rid));
        if !valid_id(&rid) {
            return Err(format!("{where_}: id must be lower-case letters, digits and '-'"));
        }
        if out.iter().any(|x| x.id == rid) {
            return Err(format!("{where_}: duplicate id"));
        }
        if !LANGUAGES.contains(&s("language").as_str()) {
            return Err(format!("{where_}: language must be one of {}", py_list(LANGUAGES)));
        }
        if !SPLITS.contains(&s("split").as_str()) {
            return Err(format!("{where_}: split must be one of {}", py_list(SPLITS)));
        }
        if !FORMATS.contains(&s("format").as_str()) {
            return Err(format!("{where_}: format must be one of {}", py_list(FORMATS)));
        }
        if !is_hex_lower(&s("sha256"), &[64]) {
            return Err(format!("{where_}: sha256 must be 64 lower-case hex digits"));
        }
        if r.contains_key("commit") && !is_hex_lower(&s("commit"), &[40, 64]) {
            return Err(format!("{where_}: commit must be a full git object id"));
        }
        for k in ["url", "upstream"] {
            if !https_url(&s(k)) {
                return Err(format!("{where_}: {k} must be an https URL"));
            }
        }
        let root = safe_relpath(&s("root"), &format!("{where_}: root"))?;
        out.push(Repo { id: rid, split: s("split"), url: s("url"), sha256: s("sha256"), format: s("format"), root });
    }
    let n = out.len();
    let holdout = out.iter().filter(|r| r.split == "holdout").count();
    if holdout < 1 || (holdout as f64 - fraction * n as f64).abs() >= 1.0 {
        return Err(format!("{p}: {holdout} of {n} repositories are held out; about {:.0}% must be (at least one)", fraction * 100.0));
    }
    Ok(Manifest { path: path.to_path_buf(), repos: out })
}

pub fn archive_name(repo: &Repo) -> CResult<String> {
    let name = repo.url.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    safe_relpath(name, &format!("repo {}: url", repo.id))
}

pub fn sha256_file(path: &Path) -> CResult<String> {
    let mut f = fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("{}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()))
}

/// Every file under `root`, as `/`-separated paths relative to it, in the
/// order of Python's os.walk with sorted names: a directory's files, then its
/// subdirectories. A link to a directory is listed with the directories and
/// not entered (os.walk's default); any other entry is a file.
pub fn walk_files(root: &Path) -> CResult<Vec<String>> {
    fn walk(dir: &Path, rel: &str, out: &mut Vec<String>) -> CResult<()> {
        let mut files = Vec::new();
        let mut dirs = Vec::new();
        for e in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
            let e = e.map_err(|e| format!("{}: {e}", dir.display()))?;
            let name = e.file_name().into_string().map_err(|n| format!("{}: {n:?} is not UTF-8", dir.display()))?;
            let ft = e.file_type().map_err(|e| format!("{}: {e}", dir.display()))?;
            if ft.is_dir() {
                dirs.push(name);
            } else if !(ft.is_symlink() && e.path().is_dir()) {
                files.push(name);
            }
        }
        files.sort();
        dirs.sort();
        let join = |n: &str| if rel.is_empty() { n.to_string() } else { format!("{rel}/{n}") };
        out.extend(files.iter().map(|f| join(f)));
        for d in dirs {
            walk(&dir.join(&d), &join(&d), out)?;
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(root, "", &mut out)?;
    Ok(out)
}

/// SHA-256 over every file's relative path and content, in sorted order.
pub fn tree_digest(root: &Path) -> CResult<String> {
    let mut h = Sha256::new();
    for rel in walk_files(root)? {
        h.update(rel.as_bytes());
        h.update(b"\0");
        h.update(sha256_file(&join_rel(root, &rel))?.as_bytes());
        h.update(b"\n");
    }
    Ok(hex(&h.finalize()))
}

fn remove_tree(path: &Path) -> CResult<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => fs::remove_dir_all(path).map_err(|e| format!("{}: {e}", path.display())),
        Ok(_) => fs::remove_file(path).map_err(|e| format!("{}: {e}", path.display())),
        Err(_) => Ok(()),
    }
}

pub fn repo_dir(cache: &Path, repo: &Repo) -> PathBuf {
    cache.join(&repo.id)
}

pub fn scan_root(cache: &Path, repo: &Repo) -> PathBuf {
    join_rel(&repo_dir(cache, repo).join("tree"), &repo.root)
}

fn stamp_path(cache: &Path, repo: &Repo) -> PathBuf {
    repo_dir(cache, repo).join("VERIFIED.json")
}

fn read_stamp(cache: &Path, repo: &Repo) -> Option<J> {
    let raw = read_capped(&stamp_path(cache, repo), 1 << 20).ok()?;
    pyjson::parse(&raw).ok()
}

/// The extracted tree is the manifest's archive, unmodified.
pub fn is_verified(cache: &Path, repo: &Repo) -> bool {
    let Some(s) = read_stamp(cache, repo) else { return false };
    let tree = repo_dir(cache, repo).join("tree");
    if s.get("sha256").and_then(J::as_str) != Some(repo.sha256.as_str()) || !tree.is_dir() {
        return false;
    }
    match (s.get("tree_sha256").and_then(J::as_str), tree_digest(&tree)) {
        (Some(want), Ok(got)) => want == got,
        _ => false,
    }
}

/// Put the archive at dest, from the mirror if it has one, else the URL.
fn obtain(repo: &Repo, dest: &Path, mirror: Option<&Path>, lim: &Limits) -> CResult<String> {
    let name = archive_name(repo)?;
    if let Some(m) = mirror {
        let src = m.join(&name);
        if src.is_file() {
            let size = fs::metadata(&src).map_err(|e| format!("{}: {e}", src.display()))?.len();
            if size > lim.archive_bytes {
                return Err(format!("{}: larger than {} bytes", src.display(), lim.archive_bytes));
            }
            fs::copy(&src, dest).map_err(|e| format!("{}: {e}", src.display()))?;
            return Ok(src.display().to_string());
        }
    }
    if !repo.url.starts_with("https://") {
        return Err(format!("{}: only https URLs are fetched", repo.url));
    }
    let data = https_get(&repo.url, lim.archive_bytes)?;
    fs::write(dest, data).map_err(|e| format!("{}: {e}", dest.display()))?;
    Ok(repo.url.clone())
}

struct Budget {
    lim: Limits,
    where_: String,
    members: u64,
    bytes: u64,
}

impl Budget {
    fn member(&mut self, size: u64) -> CResult<()> {
        self.members += 1;
        let lim = self.lim;
        if self.members > lim.members {
            return Err(format!("{}: more than {} members", self.where_, lim.members));
        }
        if size > lim.file_bytes {
            return Err(format!("{}: a member is larger than {} bytes", self.where_, lim.file_bytes));
        }
        self.bytes += size;
        if self.bytes > lim.total_bytes {
            return Err(format!("{}: more than {} bytes uncompressed", self.where_, lim.total_bytes));
        }
        Ok(())
    }
}

/// `root` joined with a `/`-separated relative path.
pub fn join_rel(root: &Path, rel: &str) -> PathBuf {
    let mut p = root.to_path_buf();
    for part in rel.split('/') {
        p.push(part);
    }
    p
}

/// Write one member; any I/O failure is the archive's (Err(None) carries an
/// I/O message to be wrapped, Err(Some) a message of its own).
fn write_member(dest_root: &Path, rel: &str, reader: &mut dyn Read, size: u64, lim: &Limits) -> Result<(), (bool, String)> {
    let target = join_rel(dest_root, rel);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| (false, e.to_string()))?;
    }
    if fs::symlink_metadata(&target).is_ok() {
        return Err((true, format!("{rel}: appears twice in the archive")));
    }
    let mut out = fs::File::create(&target).map_err(|e| (false, e.to_string()))?;
    let mut buf = vec![0u8; 1 << 20];
    let mut written: u64 = 0;
    loop {
        let n = reader.read(&mut buf).map_err(|e| (false, e.to_string()))?;
        if n == 0 {
            break;
        }
        written += n as u64;
        if written > size || written > lim.file_bytes {
            return Err((true, format!("{rel}: longer than its header says")));
        }
        std::io::Write::write_all(&mut out, &buf[..n]).map_err(|e| (false, e.to_string()))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).map_err(|e| (false, e.to_string()))?;
    }
    Ok(())
}

fn extract_tar(archive: &Path, dest_root: &Path, where_: &str, lim: &Limits) -> CResult<()> {
    let bad = |e: String| format!("{where_}: not a readable tar.gz archive ({e})");
    let wrap = |(own, msg): (bool, String)| if own { msg } else { bad(msg) };
    let mut budget = Budget { lim: *lim, where_: where_.to_string(), members: 0, bytes: 0 };
    let file = fs::File::open(archive).map_err(|e| bad(e.to_string()))?;
    let mut t = tar::Archive::new(flate2::read::MultiGzDecoder::new(file));
    for m in t.entries().map_err(|e| bad(e.to_string()))? {
        let mut m = m.map_err(|e| bad(e.to_string()))?;
        let ty = m.header().entry_type();
        if ty.is_pax_global_extensions() || ty.is_pax_local_extensions() {
            continue;
        }
        let name_bytes = m.path_bytes().into_owned();
        let name = String::from_utf8(name_bytes).map_err(|_| bad("a member name is not UTF-8".into()))?;
        let rel = safe_relpath(&name, &format!("{where_}: member"))?;
        // tarfile reads an old-style regular entry named with a trailing / as a directory.
        let is_dir = ty.is_dir() || (ty.as_byte() == 0 && name.ends_with('/'));
        if is_dir {
            budget.member(0)?;
            fs::create_dir_all(join_rel(dest_root, &rel)).map_err(|e| bad(e.to_string()))?;
            continue;
        }
        let regular = ty == tar::EntryType::Regular || ty.as_byte() == 0 || ty.is_contiguous() || ty.is_gnu_sparse();
        if !regular {
            return Err(format!("{where_}: {} is a link or special file; only files and directories are extracted", py_repr(&rel)));
        }
        let size = m.size();
        budget.member(size)?;
        write_member(dest_root, &rel, &mut m, size, lim).map_err(wrap)?;
    }
    Ok(())
}

fn extract_zip(archive: &Path, dest_root: &Path, where_: &str, lim: &Limits) -> CResult<()> {
    let bad = |e: String| format!("{where_}: not a readable zip archive ({e})");
    let wrap = |(own, msg): (bool, String)| if own { msg } else { bad(msg) };
    let mut budget = Budget { lim: *lim, where_: where_.to_string(), members: 0, bytes: 0 };
    let file = fs::File::open(archive).map_err(|e| bad(e.to_string()))?;
    let mut z = zip::ZipArchive::new(file).map_err(|e| bad(e.to_string()))?;
    for i in 0..z.len() {
        let mut f = z.by_index(i).map_err(|e| bad(e.to_string()))?;
        let name = f.name().map_err(|e| bad(e.to_string()))?.into_owned();
        let rel = safe_relpath(&name, &format!("{where_}: member"))?;
        let mode = f.external_attributes() >> 16;
        if name.ends_with('/') {
            budget.member(0)?;
            fs::create_dir_all(join_rel(dest_root, &rel)).map_err(|e| bad(e.to_string()))?;
            continue;
        }
        let fmt = mode & 0o170000;
        if fmt != 0 && fmt != 0o100000 {
            return Err(format!("{where_}: {} is a link or special file; only files and directories are extracted", py_repr(&rel)));
        }
        let size = f.size();
        budget.member(size)?;
        write_member(dest_root, &rel, &mut f, size, lim).map_err(wrap)?;
    }
    Ok(())
}

/// A fresh directory `tree.<n>` in `dir` (Python's mkdtemp(prefix="tree.")).
fn staging_dir(dir: &Path) -> CResult<PathBuf> {
    for n in 0..1000u32 {
        let p = dir.join(format!("tree.{}.{n}", std::process::id()));
        match fs::create_dir(&p) {
            Ok(()) => return Ok(p),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("{}: {e}", p.display())),
        }
    }
    Err(format!("{}: no free staging directory", dir.display()))
}

pub fn fetch_one(repo: &Repo, cache: &Path, mirror: Option<&Path>, lim: &Limits, log: &mut dyn FnMut(String)) -> CResult<()> {
    let rdir = repo_dir(cache, repo);
    if is_verified(cache, repo) {
        log(format!("{}: cached, sha256 {}", repo.id, repo.sha256));
        return Ok(());
    }
    fs::create_dir_all(&rdir).map_err(|e| format!("{}: {e}", rdir.display()))?;
    let stamp = stamp_path(cache, repo);
    if stamp.exists() {
        fs::remove_file(&stamp).map_err(|e| format!("{}: {e}", stamp.display()))?;
    }
    remove_tree(&rdir.join("tree"))?;
    let name = archive_name(repo)?;
    let archive = rdir.join(&name);
    if !(archive.is_file() && sha256_file(&archive)? == repo.sha256) {
        let tmp = rdir.join(format!("{name}.part"));
        let got = obtain(repo, &tmp, mirror, lim).and_then(|source| {
            let digest = sha256_file(&tmp)?;
            if digest != repo.sha256 {
                return Err(format!("{}: SHA-256 of {source} is {digest}, the manifest pins {}; refusing it", repo.id, repo.sha256));
            }
            fs::rename(&tmp, &archive).map_err(|e| format!("{}: {e}", archive.display()))
        });
        if tmp.exists() {
            let _ = fs::remove_file(&tmp);
        }
        got?;
    }
    let size = fs::metadata(&archive).map_err(|e| format!("{}: {e}", archive.display()))?.len();
    if size > lim.archive_bytes {
        return Err(format!("{}: archive larger than {} bytes", repo.id, lim.archive_bytes));
    }
    let staging = staging_dir(&rdir)?;
    let tree = rdir.join("tree");
    let done = (|| {
        let where_ = format!("{} ({name})", repo.id);
        if repo.format == "tar.gz" {
            extract_tar(&archive, &staging, &where_, lim)?;
        } else {
            extract_zip(&archive, &staging, &where_, lim)?;
        }
        if !join_rel(&staging, &repo.root).is_dir() {
            return Err(format!("{where_}: the archive has no root directory {}", py_repr(&repo.root)));
        }
        fs::rename(&staging, &tree).map_err(|e| format!("{}: {e}", tree.display()))
    })();
    if done.is_err() {
        let _ = remove_tree(&staging);
    }
    done?;
    let stamp_doc = J::Obj(vec![
        ("id".into(), J::Str(repo.id.clone())),
        ("sha256".into(), J::Str(repo.sha256.clone())),
        ("tree_sha256".into(), J::Str(tree_digest(&tree)?)),
    ]);
    fs::write(&stamp, pyjson::dumps(&stamp_doc, Style { indent: Some(1), ..DEFAULT }) + "\n")
        .map_err(|e| format!("{}: {e}", stamp.display()))?;
    log(format!("{}: sha256 {} verified, extracted to {}", repo.id, repo.sha256, scan_root(cache, repo).display()));
    Ok(())
}

pub fn fetch(
    manifest: &Manifest,
    cache: &Path,
    mirror: Option<&Path>,
    only: &[String],
    lim: &Limits,
    log: &mut dyn FnMut(String),
) -> CResult<()> {
    let ids: Vec<String> = if only.is_empty() { manifest.repos.iter().map(|r| r.id.clone()).collect() } else { only.to_vec() };
    for rid in ids {
        let Some(repo) = manifest.by_id(&rid) else {
            return Err(format!("no repo {} in {}", py_repr(&rid), manifest.path.display()));
        };
        fetch_one(repo, cache, mirror, lim, log)?;
    }
    Ok(())
}

pub fn main(args: Vec<String>) -> u8 {
    let usage = |msg: &str| {
        eprintln!("error: {msg}\n{USAGE}");
        2
    };
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{USAGE}");
        return 0;
    }
    let mut manifest = default_manifest();
    let mut cache: Option<PathBuf> = None;
    let mut mirror: Option<PathBuf> = None;
    let mut only: Vec<String> = Vec::new();
    let mut cmd: Option<String> = None;
    let mut pos: Vec<String> = Vec::new();
    let mut it = args.into_iter().peekable();
    while let Some(arg) = it.next() {
        let (flag, inline) = crate::common::split_flag(&arg);
        let value = |it: &mut std::iter::Peekable<std::vec::IntoIter<String>>| inline.clone().or_else(|| it.next());
        match flag.as_str() {
            "--manifest" if cmd.is_none() => match value(&mut it) {
                Some(v) => manifest = PathBuf::from(v),
                None => return usage("--manifest expects a value"),
            },
            "--cache" if matches!(cmd.as_deref(), Some("fetch" | "path")) => match value(&mut it) {
                Some(v) => cache = Some(PathBuf::from(v)),
                None => return usage("--cache expects a value"),
            },
            "--mirror" if cmd.as_deref() == Some("fetch") => match value(&mut it) {
                Some(v) => mirror = Some(PathBuf::from(v)),
                None => return usage("--mirror expects a value"),
            },
            "--only" if cmd.as_deref() == Some("fetch") => {
                only.clear();
                if let Some(v) = inline.clone() {
                    only.push(v);
                }
                while let Some(next) = it.peek() {
                    if next.starts_with('-') {
                        break;
                    }
                    only.extend(it.next());
                }
                if only.is_empty() {
                    return usage("--only expects at least one ID");
                }
            }
            f if f.starts_with('-') => return usage(&format!("unrecognized argument: {arg}")),
            _ if cmd.is_none() => {
                if !["fetch", "check", "path"].contains(&arg.as_str()) {
                    return usage(&format!("unknown command {arg}"));
                }
                cmd = Some(arg);
            }
            _ => pos.push(arg),
        }
    }
    let Some(cmd) = cmd else { return usage("a command is required") };
    let want = usize::from(cmd == "path");
    if pos.len() != want {
        return usage(&format!("{cmd} takes {want} positional argument(s)"));
    }
    let run = || -> CResult<()> {
        let m = load_manifest(&manifest)?;
        let cache = cache.clone().unwrap_or_else(default_cache);
        match cmd.as_str() {
            "fetch" => fetch(&m, &cache, mirror.as_deref(), &only, &LIMITS, &mut |l| println!("{l}")),
            "check" => {
                let held = m.repos.iter().filter(|r| r.split == "holdout").count();
                println!("{} repositories, {held} held out", m.repos.len());
                Ok(())
            }
            _ => {
                let id = &pos[0];
                let repo = m.by_id(id).ok_or_else(|| format!("no repo {}", py_repr(id)))?;
                println!("{}", scan_root(&cache, repo).display());
                Ok(())
            }
        }
    };
    match run() {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: {e}");
            2
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::common::TempDir;
    use std::io::Write;

    /// A tar.gz of `files`, with raw member names (so hostile ones can be
    /// written) and an optional extra header per member kind.
    pub fn make_tar(path: &Path, files: &[(&str, &[u8])], extra: &[(&str, tar::EntryType, &str)]) -> String {
        let gz = flate2::write::GzEncoder::new(fs::File::create(path).unwrap(), flate2::Compression::default());
        let mut t = tar::Builder::new(gz);
        let raw_name = |h: &mut tar::Header, name: &str| {
            let old = h.as_old_mut();
            old.name = [0; 100];
            old.name[..name.len()].copy_from_slice(name.as_bytes());
        };
        for (name, data) in files {
            let mut h = tar::Header::new_ustar();
            raw_name(&mut h, name);
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_entry_type(tar::EntryType::Regular);
            h.set_cksum();
            t.append(&h, *data).unwrap();
        }
        for (name, ty, link) in extra {
            let mut h = tar::Header::new_ustar();
            raw_name(&mut h, name);
            h.set_size(0);
            h.set_entry_type(*ty);
            if !link.is_empty() {
                h.set_link_name(link).unwrap();
            }
            h.set_cksum();
            t.append(&h, std::io::empty()).unwrap();
        }
        t.into_inner().unwrap().finish().unwrap();
        sha256_file(path).unwrap()
    }

    /// A zip of `files`; a member marked `true` is a symlink to its data.
    pub fn make_zip(path: &Path, files: &[(&str, &[u8], bool)]) -> String {
        let mut z = zip::ZipWriter::new(fs::File::create(path).unwrap());
        for (name, data, link) in files {
            let o = zip::write::SimpleFileOptions::default();
            if *link {
                z.add_symlink(*name, std::str::from_utf8(data).unwrap(), o).unwrap();
            } else {
                z.start_file(*name, o).unwrap();
                z.write_all(data).unwrap();
            }
        }
        z.finish().unwrap();
        sha256_file(path).unwrap()
    }

    pub fn entry(id: &str, sha: &str, split: &str, archive: &str, format: &str) -> String {
        format!(
            "[[repo]]\nid = \"{id}\"\nlanguage = \"rust\"\nsplit = \"{split}\"\nurl = \"https://example.invalid/{archive}\"\n\
             sha256 = \"{sha}\"\nformat = \"{format}\"\nroot = \"pkg\"\nupstream = \"https://example.invalid/{id}\"\n\
             version = \"1.0.0\"\nlicense = \"MIT\"\n\n"
        )
    }

    /// A temporary corpus: a manifest, a mirror of archives and a cache.
    pub struct Fixture {
        pub dir: TempDir,
    }

    impl Fixture {
        pub fn new() -> Self {
            let dir = TempDir::new("corpus-test");
            for d in ["mirror", "cache", "corpus/labels", "corpus/holdout"] {
                fs::create_dir_all(dir.0.join(d)).unwrap();
            }
            Fixture { dir }
        }
        pub fn p(&self, rel: &str) -> PathBuf {
            self.dir.0.join(rel)
        }
        pub fn manifest(&self) -> PathBuf {
            self.p("corpus/MANIFEST.toml")
        }
        pub fn write_manifest(&self, text: &str) {
            fs::write(self.manifest(), format!("schema_version = 1\n\n{text}")).unwrap();
        }
        /// r0 (held out, with `sha`, a tar.gz unless `zip`) and four training repositories.
        pub fn one(&self, sha: &str, zip: bool) {
            let (name, fmt) = if zip { ("r0.zip", "zip") } else { ("r0.tar.gz", "tar.gz") };
            let mut text = entry("r0", sha, "holdout", name, fmt);
            for i in 1..5 {
                text += &entry(&format!("r{i}"), &"0".repeat(64), "train", &format!("r{i}.tar.gz"), "tar.gz");
            }
            self.write_manifest(&text);
        }
        pub fn setup_tar(&self, files: &[(&str, &[u8])], extra: &[(&str, tar::EntryType, &str)]) -> String {
            let sha = make_tar(&self.p("mirror/r0.tar.gz"), files, extra);
            self.one(&sha, false);
            sha
        }
        pub fn fetch_with(&self, lim: &Limits) -> CResult<()> {
            let m = load_manifest(&self.manifest())?;
            fetch(&m, &self.p("cache"), Some(&self.p("mirror")), &["r0".to_string()], lim, &mut |_| {})
        }
        pub fn fetch(&self) -> CResult<()> {
            self.fetch_with(&LIMITS)
        }
        pub fn repo(&self) -> Repo {
            load_manifest(&self.manifest()).unwrap().by_id("r0").unwrap().clone()
        }
    }

    fn five() -> Vec<String> {
        (0..5)
            .map(|i| entry(&format!("r{i}"), &"0".repeat(64), if i == 0 { "holdout" } else { "train" }, &format!("r{i}.tar.gz"), "tar.gz"))
            .collect()
    }

    #[test]
    fn a_valid_manifest_loads() {
        let f = Fixture::new();
        f.write_manifest(&five().concat());
        let m = load_manifest(&f.manifest()).unwrap();
        assert_eq!(m.repos.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), ["r0", "r1", "r2", "r3", "r4"]);
    }

    #[test]
    fn bad_entries_are_refused() {
        let zeros = "0".repeat(64);
        let cases: [(&str, &str, String); 11] = [
            ("unknown key", "license = \"MIT\"", "license = \"MIT\"\nextra = \"x\"".into()),
            ("short sha", &zeros, "abc".into()),
            ("upper-case sha", &zeros, "A".repeat(64)),
            ("plain http", "url = \"https://", "url = \"http://".into()),
            ("bad split", "split = \"train\"", "split = \"test\"".into()),
            ("bad format", "format = \"tar.gz\"", "format = \"rar\"".into()),
            ("escaping root", "root = \"pkg\"", "root = \"../x\"".into()),
            ("absolute root", "root = \"pkg\"", "root = \"/x\"".into()),
            ("bad id", "id = \"r1\"", "id = \"Bad Id\"".into()),
            ("bad language", "language = \"rust\"", "language = \"cobol\"".into()),
            ("bad commit", "license = \"MIT\"", "license = \"MIT\"\ncommit = \"xyz\"".into()),
        ];
        let f = Fixture::new();
        for (what, from, to) in cases {
            let mut repos = five();
            repos[1] = repos[1].replacen(from, &to, 1);
            f.write_manifest(&repos.concat());
            assert!(load_manifest(&f.manifest()).is_err(), "{what}");
        }
    }

    #[test]
    fn duplicate_ids_and_a_missing_holdout_are_refused() {
        let f = Fixture::new();
        let mut repos = five();
        repos[2] = repos[2].replace("id = \"r2\"", "id = \"r1\"");
        f.write_manifest(&repos.concat());
        assert!(load_manifest(&f.manifest()).err().unwrap().contains("duplicate"));
        let mut repos = five();
        repos[0] = repos[0].replace("holdout", "train");
        f.write_manifest(&repos.concat());
        let e = load_manifest(&f.manifest()).err().unwrap();
        assert!(e.ends_with("0 of 5 repositories are held out; about 20% must be (at least one)"), "{e}");
    }

    fn with_fraction(f: &Fixture, repos: &[String], fraction: &str) {
        fs::write(f.manifest(), format!("schema_version = 1\nholdout_fraction = {fraction}\n\n{}", repos.concat())).unwrap();
    }

    #[test]
    fn a_declared_holdout_fraction_is_honoured() {
        let f = Fixture::new();
        let mut repos: Vec<String> = (0..10)
            .map(|i| entry(&format!("r{i}"), &"0".repeat(64), if i < 5 { "holdout" } else { "train" }, "x.tar.gz", "tar.gz"))
            .collect();
        f.write_manifest(&repos.concat());
        assert!(load_manifest(&f.manifest()).err().unwrap().contains("held out"));
        with_fraction(&f, &repos, "0.5");
        assert_eq!(load_manifest(&f.manifest()).unwrap().repos.len(), 10);
        for r in &mut repos[1..4] {
            *r = r.replace("holdout", "train");
        }
        with_fraction(&f, &repos, "0.5");
        let e = load_manifest(&f.manifest()).err().unwrap();
        assert!(e.contains("2 of 10 repositories are held out; about 50% must be"), "{e}");
    }

    #[test]
    fn a_bad_holdout_fraction_is_refused() {
        let f = Fixture::new();
        for bad in ["0.1", "0.7", "1", "\"0.5\"", "true", "nan"] {
            with_fraction(&f, &five(), bad);
            let e = load_manifest(&f.manifest()).err().unwrap();
            assert!(e.contains("holdout_fraction must be a decimal from 0.2 to 0.6"), "{bad}: {e}");
        }
    }

    #[test]
    fn malformed_toml_is_an_error() {
        let f = Fixture::new();
        fs::write(f.manifest(), "schema_version = 1\n[[repo]\nid = ").unwrap();
        assert!(load_manifest(&f.manifest()).is_err());
    }

    #[test]
    fn relative_paths_are_checked() {
        assert_eq!(safe_relpath("./a//b/./c", "x").unwrap(), "a/b/c");
        for bad in ["", "/a", "a\\b", "C:x", "a/../b", "..", ".", "a\0b"] {
            assert!(safe_relpath(bad, "x").is_err(), "{bad:?}");
        }
        assert_eq!(py_repr("it's"), "\"it's\"");
        assert_eq!(py_list(["a", "b"]), "['a', 'b']");
    }

    #[test]
    fn the_tree_digest_is_the_one_corpus_py_wrote() {
        // The value Python's tree_digest gave for this tree: a directory's
        // files before its subdirectories, names in byte order.
        let d = TempDir::new("tree-digest");
        for (rel, data) in [("b.js", "1"), ("a/c.js", "2"), ("a.js", "3"), ("z/x", "4"), ("a/b/d", "5"), ("A", "6")] {
            let p = join_rel(&d.0, rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, data).unwrap();
        }
        assert_eq!(tree_digest(&d.0).unwrap(), "2aef691af16f36c1f6a772e0a302eb28bed242a0fae57ff914b50aae015e3d44");
        assert_eq!(walk_files(&d.0).unwrap(), ["A", "a.js", "b.js", "a/c.js", "a/b/d", "z/x"]);
    }

    #[test]
    fn fetch_verifies_extracts_and_stamps() {
        let f = Fixture::new();
        let sha = f.setup_tar(&[("pkg/src/a.rs", b"fn main() {}\n"), ("pkg/README", b"x")], &[]);
        f.fetch().unwrap();
        let repo = f.repo();
        let root = scan_root(&f.p("cache"), &repo);
        assert_eq!(fs::read(root.join("src/a.rs")).unwrap(), b"fn main() {}\n");
        assert!(is_verified(&f.p("cache"), &repo));
        let stamp = fs::read_to_string(f.p("cache/r0/VERIFIED.json")).unwrap();
        assert!(stamp.starts_with(&format!("{{\n \"id\": \"r0\",\n \"sha256\": \"{sha}\",\n \"tree_sha256\": \"")), "{stamp}");
        assert!(stamp.ends_with("\"\n}\n"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(root.join("README")).unwrap().permissions().mode() & 0o777, 0o644);
        }
        // A second fetch from an empty cache gives the same tree.
        let first = tree_digest(&root).unwrap();
        fs::remove_dir_all(f.p("cache/r0")).unwrap();
        f.fetch().unwrap();
        assert_eq!(tree_digest(&root).unwrap(), first);
    }

    #[test]
    fn a_sha_mismatch_is_refused_before_extraction() {
        let f = Fixture::new();
        f.setup_tar(&[("pkg/a.rs", b"fn a() {}")], &[]);
        make_tar(&f.p("mirror/r0.tar.gz"), &[("pkg/a.rs", b"fn evil() {}")], &[]);
        let e = f.fetch().err().unwrap();
        assert!(e.contains("SHA-256 of") && e.ends_with("; refusing it"), "{e}");
        assert!(!f.p("cache/r0/tree").exists());
        assert!(!f.p("cache/r0/r0.tar.gz.part").exists());
        assert!(!is_verified(&f.p("cache"), &f.repo()));
    }

    #[test]
    fn an_edited_tree_is_extracted_again() {
        let f = Fixture::new();
        f.setup_tar(&[("pkg/a.rs", b"fn a() {}")], &[]);
        f.fetch().unwrap();
        let repo = f.repo();
        let a = scan_root(&f.p("cache"), &repo).join("a.rs");
        fs::OpenOptions::new().append(true).open(&a).unwrap().write_all(b"// added").unwrap();
        assert!(!is_verified(&f.p("cache"), &repo));
        f.fetch().unwrap();
        assert!(is_verified(&f.p("cache"), &repo));
        assert_eq!(fs::read(&a).unwrap(), b"fn a() {}");
    }

    #[test]
    fn hostile_archives_fail_cleanly() {
        use tar::EntryType as T;
        type Case<'a> = (&'a str, &'a [(&'a str, &'a [u8])], &'a [(&'a str, T, &'a str)]);
        let cases: [Case; 7] = [
            ("parent traversal", &[("pkg/../../escape.rs", b"x")], &[]),
            ("absolute path", &[("/tmp/escape.rs", b"x")], &[]),
            ("backslash path", &[("pkg\\..\\escape.rs", b"x")], &[]),
            ("symlink", &[("pkg/a.rs", b"x")], &[("pkg/link", T::Symlink, "/etc/passwd")]),
            ("hard link", &[("pkg/a.rs", b"x")], &[("pkg/hard", T::Link, "pkg/a.rs")]),
            ("device", &[("pkg/a.rs", b"x")], &[("pkg/dev", T::Char, "")]),
            ("twice", &[("pkg/a.rs", b"x"), ("pkg//a.rs", b"y")], &[]),
        ];
        for (what, files, extra) in cases {
            let f = Fixture::new();
            f.setup_tar(files, extra);
            let e = f.fetch().err().unwrap_or_else(|| panic!("{what}: extracted"));
            assert!(e.starts_with("r0 (r0.tar.gz): ") || e.contains("appears twice"), "{what}: {e}");
            assert!(!f.p("escape.rs").exists() && !f.p("cache/escape.rs").exists(), "{what}");
            assert!(!f.p("cache/r0/tree").exists(), "{what}");
            let left: Vec<_> = fs::read_dir(f.p("cache/r0")).unwrap().flatten().map(|e| e.file_name()).collect();
            assert_eq!(left, ["r0.tar.gz"], "{what}: the staging directory is removed");
        }
    }

    #[test]
    fn size_and_member_caps() {
        let f = Fixture::new();
        f.setup_tar(&[("pkg/big.bin", &[0u8; 4096]), ("pkg/a", b"1"), ("pkg/b", b"2")], &[]);
        let e = f.fetch_with(&Limits { total_bytes: 1024, ..LIMITS }).err().unwrap();
        assert!(e.ends_with("more than 1024 bytes uncompressed"), "{e}");
        let e = f.fetch_with(&Limits { members: 2, ..LIMITS }).err().unwrap();
        assert!(e.ends_with("more than 2 members"), "{e}");
        let e = f.fetch_with(&Limits { file_bytes: 100, ..LIMITS }).err().unwrap();
        assert!(e.ends_with("a member is larger than 100 bytes"), "{e}");
        fs::remove_dir_all(f.p("cache/r0")).unwrap();
        let e = f.fetch_with(&Limits { archive_bytes: 10, ..LIMITS }).err().unwrap();
        assert!(e.ends_with("larger than 10 bytes"), "{e}");
        f.fetch().unwrap();
    }

    #[test]
    fn a_corrupt_archive_fails_cleanly() {
        let f = Fixture::new();
        fs::write(f.p("mirror/r0.tar.gz"), b"\x1f\x8b\x08\x00not really gzip").unwrap();
        f.one(&sha256_file(&f.p("mirror/r0.tar.gz")).unwrap(), false);
        let e = f.fetch().err().unwrap();
        assert!(e.starts_with("r0 (r0.tar.gz): not a readable tar.gz archive ("), "{e}");
        fs::write(f.p("mirror/r0.zip"), b"PK\x03\x04 not really a zip").unwrap();
        f.one(&sha256_file(&f.p("mirror/r0.zip")).unwrap(), true);
        let e = f.fetch().err().unwrap();
        assert!(e.starts_with("r0 (r0.zip): not a readable zip archive ("), "{e}");
    }

    #[test]
    fn zip_archives() {
        let f = Fixture::new();
        let sha = make_zip(&f.p("mirror/r0.zip"), &[("pkg/Main.java", b"class Main {}\n", false)]);
        f.one(&sha, true);
        f.fetch().unwrap();
        assert!(scan_root(&f.p("cache"), &f.repo()).join("Main.java").is_file());
        for (what, files) in [
            ("escape", &[("../escape.java", &b"x"[..], false)][..]),
            ("symlink", &[("pkg/a", &b"x"[..], false), ("pkg/link", &b"/etc/passwd"[..], true)][..]),
        ] {
            let f = Fixture::new();
            let sha = make_zip(&f.p("mirror/r0.zip"), files);
            f.one(&sha, true);
            let e = f.fetch().err().unwrap_or_else(|| panic!("{what}: extracted"));
            assert!(e.starts_with("r0 (r0.zip): "), "{what}: {e}");
            assert!(!f.p("cache/r0/tree").exists(), "{what}");
        }
    }

    #[test]
    fn a_missing_root_fails() {
        let f = Fixture::new();
        f.setup_tar(&[("other/a.rs", b"x")], &[]);
        let e = f.fetch().err().unwrap();
        assert_eq!(e, "r0 (r0.tar.gz): the archive has no root directory 'pkg'");
    }

    #[test]
    fn the_command_line() {
        let f = Fixture::new();
        f.write_manifest(&five().concat());
        let m = f.manifest().display().to_string();
        let run = |args: &[&str]| main(args.iter().map(|s| s.to_string()).collect());
        assert_eq!(run(&["--manifest", &m, "check"]), 0);
        assert_eq!(run(&["--manifest", &m, "path", "r1", "--cache", "/c"]), 0);
        assert_eq!(run(&["--manifest", &m, "path", "nope"]), 2);
        assert_eq!(run(&["--manifest", &m]), 2);
        assert_eq!(run(&["--manifest", &m, "frobnicate"]), 2);
        assert_eq!(run(&["--manifest", &m, "fetch", "--only"]), 2);
        assert_eq!(run(&["--manifest", &m, "check", "--mirror", "x"]), 2);
        assert_eq!(run(&["--manifest", &m, "fetch", "--only", "nope"]), 2);
    }
}
