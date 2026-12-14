//! Files AegisQ finds by itself in a scanned tree are opened so that what
//! is read is what was checked (code review of 2026-12-14, AQ-08).

#![cfg(unix)]

use std::process::{Command, Output};

fn scan(dir: &std::path::Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aegisq")).arg("scan").arg(dir).env_remove("SOURCE_DATE_EPOCH").output().expect("run aegisq")
}

/// A tree can carry an `aegisq.toml` that links to a file elsewhere. Read
/// as a policy, a parse error would quote that file's text back; it is
/// refused instead, and nothing of the target shows in the output.
#[test]
fn a_linked_aegisq_toml_in_the_tree_is_not_followed() {
    let tree = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("credentials");
    std::fs::write(&secret, "aws_secret_access_key = PLANTED-SECRET-VALUE\n").unwrap();
    std::fs::write(tree.path().join("app.py"), "import hashlib\nh = hashlib.md5(b'x')\n").unwrap();
    std::os::unix::fs::symlink(&secret, tree.path().join("aegisq.toml")).unwrap();

    let out = scan(tree.path());
    let all = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(!all.contains("PLANTED-SECRET-VALUE"), "the link target leaked into the output:\n{all}");
    assert_eq!(out.status.code(), Some(2), "{all}");
    assert!(all.contains("symbolic link"), "{all}");
}

/// A policy file larger than the cap is refused before it is parsed.
#[test]
fn an_oversized_aegisq_toml_is_refused() {
    let tree = tempfile::tempdir().unwrap();
    let mut big = String::from("[mosca]\n");
    big.push_str(&"# padding\n".repeat(200_000));
    std::fs::write(tree.path().join("aegisq.toml"), big).unwrap();
    let out = scan(tree.path());
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains("larger than"), "{err}");
}
