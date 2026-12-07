//! `aegisq bench sizes` and `aegisq bench kat --provider-cmd` exist as
//! placeholders until their workstreams land. Until then they must refuse
//! cleanly: a usage error (exit 2) that says so, never a panic, never a
//! silent pass, and never a known-answer run that ignores the flag.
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

#[test]
fn provider_cmd_is_a_clean_usage_error_and_runs_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("ran");
    // If the stub ever started the helper, the helper would leave a marker.
    let helper = dir.path().join("helper.sh");
    std::fs::write(&helper, format!("#!/bin/sh\ntouch '{}'\n", marker.display())).unwrap();
    let out = aegisq(&["bench", "kat", "--provider-cmd", helper.to_str().unwrap(), "--provider-arg", "--flag"]);
    refused_cleanly(&out, "--provider-cmd");
    assert!(!marker.exists(), "the provider command was started");
}

#[test]
fn provider_arg_needs_provider_cmd() {
    let out = aegisq(&["bench", "kat", "--provider-arg", "x"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--provider-cmd"));
}
