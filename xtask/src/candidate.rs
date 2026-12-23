//! `cargo xtask candidate`: the frozen implementation candidate
//! (docs/CANDIDATE.md).
//!
//! ```text
//! cargo xtask candidate                     # check the tree against the pin
//! cargo xtask candidate --digest            # print the implementation digest
//! cargo xtask candidate --write --commit C  # write a new pin (owner approval needed)
//! ```
//!
//! Frozen is what `aegisq` is built from: everything under `crates/` except
//! each crate's `tests/`, everything under `vendor/`, and the root manifests, lockfile and cargo
//! configuration. The pin, docs/review/CANDIDATE.sha256, holds one
//! `<sha256>  <path>` line per frozen file; the implementation digest is the
//! SHA-256 of those lines, so one value names the whole implementation.
//!
//! The check fails on a changed, added or missing file. It says that the
//! content is the pinned content, and nothing about whether it is correct or
//! reviewed.
//!
//! Exit status: 0 the tree is the candidate, 1 it differs, 2 on a usage error
//! or an unreadable file or pin.

use std::collections::BTreeMap;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::common::{hex, read_capped, repo};

const USAGE: &str = "usage: cargo xtask candidate [--digest | --write --commit SHA]";
pub(crate) const PIN: &str = "docs/review/CANDIDATE.sha256";
const ROOT_FILES: [&str; 3] = [".cargo/config.toml", "Cargo.lock", "Cargo.toml"];
const MAX_FILE: u64 = 64 << 20;

/// Every frozen file of the tree at `root`, with its SHA-256.
fn frozen(root: &Path) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    let mut add = |rel: String| -> Result<(), String> {
        let sum = hex(&Sha256::digest(read_capped(&root.join(&rel), MAX_FILE)?));
        out.insert(rel, sum);
        Ok(())
    };
    for f in ROOT_FILES {
        add(f.to_string())?;
    }
    let mut dirs = vec!["crates".to_string()];
    match std::fs::symlink_metadata(root.join("vendor")) {
        Ok(_) => dirs.push("vendor".to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("vendor: {e}")),
    }
    while let Some(dir) = dirs.pop() {
        let at = |e: std::io::Error| format!("{dir}: {e}");
        for entry in std::fs::read_dir(root.join(&dir)).map_err(at)? {
            let entry = entry.map_err(at)?;
            let name = entry.file_name().into_string().map_err(|n| format!("{dir}: {} is not UTF-8", n.to_string_lossy()))?;
            let rel = format!("{dir}/{name}");
            let kind = entry.file_type().map_err(at)?;
            if kind.is_dir() {
                // crates/<name>/tests, and nothing deeper that is called so.
                if !(name == "tests" && dir.starts_with("crates/") && dir.split('/').count() == 2) {
                    dirs.push(rel);
                }
            } else if kind.is_file() {
                add(rel)?;
            } else {
                return Err(format!("{rel}: neither a file nor a directory"));
            }
        }
    }
    Ok(out)
}

fn lines(files: &BTreeMap<String, String>) -> String {
    files.iter().map(|(p, s)| format!("{s}  {p}\n")).collect()
}

fn digest_of(files: &BTreeMap<String, String>) -> String {
    hex(&Sha256::digest(lines(files).as_bytes()))
}

/// The implementation digest of the tree at `root`.
pub(crate) fn digest(root: &Path) -> Result<String, String> {
    frozen(root).map(|f| digest_of(&f))
}

fn parse_pin(text: &str) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for (n, line) in text.lines().enumerate() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let bad = || format!("{PIN}:{}: not `<sha256>  <path>`", n + 1);
        let (sum, path) = line.split_once("  ").ok_or_else(bad)?;
        if sum.len() != 64 || !sum.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) || path.is_empty() {
            return Err(bad());
        }
        if out.insert(path.to_string(), sum.to_string()).is_some() {
            return Err(format!("{PIN}:{}: {path} is listed twice", n + 1));
        }
    }
    if out.is_empty() {
        return Err(format!("{PIN}: lists no file"));
    }
    Ok(out)
}

fn pin(root: &Path) -> Result<BTreeMap<String, String>, String> {
    let raw = read_capped(&root.join(PIN), MAX_FILE)?;
    parse_pin(std::str::from_utf8(&raw).map_err(|e| format!("{PIN}: {e}"))?)
}

/// The implementation digest of the pinned candidate.
pub(crate) fn pinned(root: &Path) -> Result<String, String> {
    pin(root).map(|p| digest_of(&p))
}

/// What differs from the pin, one line each; empty when the tree is the
/// candidate.
pub(crate) fn differences(root: &Path) -> Result<Vec<String>, String> {
    let (want, have) = (pin(root)?, frozen(root)?);
    let mut out: Vec<String> = Vec::new();
    for (p, s) in &want {
        match have.get(p) {
            None => out.push(format!("missing: {p}")),
            Some(h) if h != s => out.push(format!("changed: {p}")),
            Some(_) => {}
        }
    }
    out.extend(have.keys().filter(|p| !want.contains_key(*p)).map(|p| format!("added:   {p}")));
    Ok(out)
}

fn write(root: &Path, commit: &str) -> Result<u8, String> {
    if commit.len() != 64 || !commit.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("--commit takes the full commit ID".into());
    }
    let files = frozen(root)?;
    let digest = digest_of(&files);
    let text = format!(
        "# The frozen implementation candidate (docs/CANDIDATE.md). Written by\n\
         # `cargo xtask candidate --write`; a new pin needs the owner's approval.\n\
         # commit: {commit}\n\
         # implementation digest: {digest}\n{}",
        lines(&files)
    );
    std::fs::write(root.join(PIN), text).map_err(|e| format!("{PIN}: {e}"))?;
    println!("{PIN}: {} files, implementation digest {digest}", files.len());
    Ok(0)
}

fn check(root: &Path) -> Result<u8, String> {
    let diff = differences(root)?;
    if diff.is_empty() {
        println!("candidate: {} files match {PIN}, implementation digest {}", pin(root)?.len(), pinned(root)?);
        return Ok(0);
    }
    eprintln!("error: the implementation is frozen for security qualification and differs from {PIN}:");
    for d in &diff {
        eprintln!("  {d}");
    }
    eprintln!("A change needs the owner's approval and a new pin (docs/CANDIDATE.md).");
    Ok(1)
}

pub fn main(args: Vec<String>) -> u8 {
    main_in(&args, &repo())
}

fn main_in(args: &[String], root: &Path) -> u8 {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        [] => check(root),
        ["--digest"] => digest(root).map(|d| {
            println!("{d}");
            0
        }),
        ["--write", "--commit", c] => write(root, c),
        ["-h" | "--help"] => {
            println!("{USAGE}");
            Ok(0)
        }
        _ => Err(format!("unrecognized arguments\n{USAGE}")),
    };
    result.unwrap_or_else(|e| {
        eprintln!("error: {e}");
        2
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::TempDir;

    fn tree(name: &str) -> TempDir {
        let t = TempDir::new(name);
        for (p, s) in [
            (".cargo/config.toml", "a"),
            ("Cargo.toml", "b"),
            ("Cargo.lock", "c"),
            ("crates/x/Cargo.toml", "d"),
            ("crates/x/src/lib.rs", "e"),
            ("crates/x/src/tests/inner.rs", "f"),
            ("crates/x/tests/it.rs", "g"),
            ("vendor/y/tests/it.rs", "h"),
            ("docs/review/.keep", ""),
        ] {
            let p = t.0.join(p);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, s).unwrap();
        }
        t
    }

    fn run(t: &TempDir, args: &[&str]) -> u8 {
        main_in(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>(), &t.0)
    }

    #[test]
    fn a_pinned_tree_passes_and_any_change_to_it_fails() {
        let t = tree("candidate-change");
        assert_eq!(run(&t, &[]), 2, "no pin yet");
        assert_eq!(run(&t, &["--write", "--commit", &"a".repeat(64)]), 0);
        assert_eq!(run(&t, &[]), 0);
        assert_eq!(digest(&t.0).unwrap(), pinned(&t.0).unwrap());
        // An integration test is not part of what ships.
        std::fs::write(t.0.join("crates/x/tests/it.rs"), "changed").unwrap();
        assert_eq!(run(&t, &[]), 0);
        for (file, what) in [
            ("crates/x/src/lib.rs", "changed: "),
            ("crates/x/src/tests/inner.rs", "changed: "),
            ("Cargo.lock", "changed: "),
            ("crates/x/build.rs", "added:   "),
            ("crates/y/Cargo.toml", "added:   "),
            ("vendor/y/tests/it.rs", "changed: "),
            ("vendor/z/src/lib.rs", "added:   "),
        ] {
            let p = t.0.join(file);
            let old = std::fs::read(&p).ok();
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, "other").unwrap();
            assert_eq!(differences(&t.0).unwrap(), [format!("{what}{file}")]);
            assert_eq!(run(&t, &[]), 1, "{file}");
            assert_ne!(digest(&t.0).unwrap(), pinned(&t.0).unwrap());
            match old {
                Some(o) => std::fs::write(&p, o).unwrap(),
                None => std::fs::remove_file(&p).unwrap(),
            }
            assert_eq!(run(&t, &[]), 0, "{file} restored");
        }
        std::fs::remove_file(t.0.join("crates/x/src/lib.rs")).unwrap();
        assert_eq!(differences(&t.0).unwrap(), ["missing: crates/x/src/lib.rs"]);
    }

    #[test]
    fn a_damaged_pin_is_an_error_not_a_pass() {
        let a = "a".repeat(64);
        for bad in ["", "# only a comment\n", "abc  x\n", &format!("{a} x\n"), &format!("{a}  x\n{a}  x\n"), &format!("{a}  \n")] {
            assert!(parse_pin(bad).is_err(), "{bad:?}");
        }
        let t = tree("candidate-pin");
        assert_eq!(run(&t, &["--write", "--commit", "abc"]), 2);
        assert_eq!(run(&t, &["--nope"]), 2);
        std::fs::write(t.0.join(PIN), "").unwrap();
        assert_eq!(run(&t, &[]), 2);
    }

    #[test]
    fn this_tree_is_the_candidate() {
        assert_eq!(differences(&repo()).unwrap(), Vec::<String>::new());
    }
}
