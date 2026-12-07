//! `aegisq bench sizes` exists as a placeholder until its workstream lands.
//! Until then it must refuse cleanly: a usage error (exit 2) that says so,
//! never a panic and never a silent pass.
#![cfg(feature = "bench")]

use std::process::{Command, Output};

fn aegisq(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aegisq")).args(args).output().unwrap()
}

fn refused_cleanly(out: &Output, what: &str) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{what}: {stderr}");
    assert!(out.stdout.is_empty(), "{what} printed: {}", String::from_utf8_lossy(&out.stdout));
    assert!(!stderr.contains("panicked") && !stderr.contains("not yet implemented"), "{what}: {stderr}");
    assert!(stderr.contains(what) && stderr.contains("not available in this build yet"), "{what}: {stderr}");
}

#[test]
fn bench_sizes_is_a_clean_usage_error() {
    refused_cleanly(&aegisq(&["bench", "sizes"]), "aegisq bench sizes");
    refused_cleanly(&aegisq(&["bench", "sizes", "--format", "json"]), "aegisq bench sizes");
}
