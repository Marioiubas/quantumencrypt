//! The exact-hash reviewer packages in docs/review/packages/ agree with
//! themselves: every path and SHA-256 in a package's tables is the one its
//! `sha256sum` file lists, every listed path appears in exactly one package,
//! and each package names the commit its hash file is named after.
//!
//! The packages pin a past commit on purpose, so this test does not compare
//! them with the working tree: a reviewer checks the pin with
//! `sha256sum -c` at that commit (the packages say how).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/review/packages")
}

/// `<64 hex>  <path>` lines, as `sha256sum` writes them.
fn hash_file(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let (hash, path) = line.split_once("  ").unwrap_or_else(|| panic!("not a sha256sum line: {line:?}"));
        assert!(hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "bad hash in {line:?}");
        assert!(out.insert(path.to_string(), hash.to_string()).is_none(), "{path} listed twice");
    }
    out
}

/// Table rows of the form | `path` | `hash` | ...
fn table_rows(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|l| {
            let cells: Vec<&str> = l.split('|').map(str::trim).collect();
            let path = cells.get(1)?.strip_prefix('`')?.strip_suffix('`')?;
            let hash = cells.get(2)?.strip_prefix('`')?.strip_suffix('`')?;
            (hash.len() == 64 && path.contains('/')).then(|| (path.to_string(), hash.to_string()))
        })
        .collect()
}

#[test]
fn every_package_matches_its_hash_file() {
    let mut checked = 0;
    for entry in std::fs::read_dir(dir()).unwrap() {
        let path = entry.unwrap().path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()).and_then(|n| n.strip_suffix(".sha256")) else { continue };
        let listed = hash_file(&std::fs::read_to_string(&path).unwrap());
        let short = name.rsplit('-').next().unwrap();
        let mut seen: BTreeMap<String, String> = BTreeMap::new();
        for gate in ["G-SEC", "G-CRYPTO"] {
            let doc_path = dir().join(format!("{gate}-{name}.md"));
            let doc = std::fs::read_to_string(&doc_path).unwrap_or_else(|e| panic!("{}: {e}", doc_path.display()));
            assert!(doc.contains(&format!("git checkout --detach {short}")), "{gate} package does not pin a commit starting {short}");
            assert!(doc.contains(&format!("{name}.sha256")), "{gate} package does not name its hash file");
            assert!(doc.contains("This package is not a review"), "{gate} package lacks its disclaimer");
            for (p, h) in table_rows(&doc) {
                assert_eq!(listed.get(&p), Some(&h), "{gate} package: {p} has another hash than {name}.sha256");
                assert!(seen.insert(p.clone(), h).is_none(), "{p} is in more than one package");
            }
        }
        assert_eq!(seen, listed, "the packages and {name}.sha256 do not list the same paths");
        checked += 1;
    }
    assert!(checked >= 1, "no package found in {}", dir().display());
}

#[test]
fn a_changed_hash_or_a_missing_path_is_caught() {
    let listed = hash_file(&format!("{}  a/b.rs\n{}  c/d.rs\n", "1".repeat(64), "2".repeat(64)));
    let rows = table_rows(&format!("| `a/b.rs` | `{}` | 3 |\n", "1".repeat(64)));
    assert_eq!(rows.len(), 1);
    assert_eq!(listed.get(&rows[0].0), Some(&rows[0].1));
    let tampered = table_rows(&format!("| `a/b.rs` | `{}` | 3 |\n", "3".repeat(64)));
    assert_ne!(listed.get(&tampered[0].0), Some(&tampered[0].1));
    let seen: BTreeMap<String, String> = rows.into_iter().collect();
    assert_ne!(seen, listed, "c/d.rs is missing from the tables");
}
