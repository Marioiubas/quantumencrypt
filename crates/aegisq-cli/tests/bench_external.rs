//! End-to-end: `aegisq bench kat --provider-cmd` with the Go `crypto/mlkem`
//! helper and with scripted helpers that misbehave. A helper that crashes,
//! hangs or answers nonsense must make the run fail (exit 1), never pass.
//!
//! The Go test is skipped when `go` is not installed, unless
//! `AEGISQ_REQUIRE_INTEROP=1` (CI sets it).
#![cfg(feature = "bench")]

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

fn aegisq(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aegisq")).args(args).output().unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn go_mlkem_helper_end_to_end() {
    if Command::new("go").arg("version").output().is_err() {
        assert!(std::env::var("AEGISQ_REQUIRE_INTEROP").map_or(true, |v| v != "1"), "AEGISQ_REQUIRE_INTEROP=1 but `go` is not installed");
        eprintln!("skipping: `go` is not installed");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("go-mlkem");
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/providers/go-mlkem");
    let built = Command::new("go").args(["build", "-o"]).arg(&exe).arg(".").current_dir(&src).output().unwrap();
    assert!(built.status.success(), "go build: {}", stderr(&built));

    let out = aegisq(&["bench", "kat", "--provider", "rustcrypto", "--provider-cmd", exe.to_str().unwrap(), "--format", "json"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    let names: Vec<_> = doc["providers"].as_array().unwrap().iter().map(|p| p["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["rustcrypto", "external:go-mlkem"]);
    let go = |op: &str| -> Vec<&Value> {
        doc["results"].as_array().unwrap().iter().filter(|r| r["provider"] == "external:go-mlkem" && r["operation"] == op).collect()
    };
    let ek_only = go("keyGen (ek only)");
    assert!(!ek_only.is_empty() && ek_only.iter().all(|r| r["verdict"] == "pass"), "{ek_only:?}");
    let encaps = go("encapsulation");
    assert!(!encaps.is_empty());
    for r in encaps {
        assert_eq!(r["verdict"], "skip");
        assert!(!r["detail"].as_str().unwrap().is_empty());
    }

    // The text report names the provider and the reason for each skip.
    let out = aegisq(&["bench", "kat", "--provider", "rustcrypto", "--provider-cmd", exe.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("external:go-mlkem") && text.contains("crypto/mlkem (out-of-process)"), "{text}");
    assert!(text.contains("external:go-mlkem: ML-KEM encapsulation: Encapsulate draws its own randomness"), "{text}");
    // And standard error says that a part was not tested (U78b-10).
    assert!(stderr(&out).contains("the provider external:go-mlkem answered"), "{}", stderr(&out));
}

#[cfg(unix)]
fn script(dir: &Path, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("helper.sh");
    let hello = r#"{"id":0,"ok":true,"outputs":{"name":"scripted","about":"a scripted test helper"}}"#;
    std::fs::write(&path, format!("#!/bin/sh\nread -r line\necho '{hello}'\n{body}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

/// The helper makes the run exit 1, with every one of its cases failed. The
/// script runs under /bin/sh: executing a file this multithreaded test
/// process has just written can fail with ETXTBSY.
#[cfg(unix)]
fn fails_the_run(body: &str, extra: &[&str]) -> Output {
    let dir = tempfile::tempdir().unwrap();
    let helper = script(dir.path(), body);
    let mut args = vec![
        "bench",
        "kat",
        "--provider",
        "rustcrypto",
        "--format",
        "json",
        "--provider-cmd",
        "/bin/sh",
        "--provider-arg",
        helper.to_str().unwrap(),
    ];
    args.extend_from_slice(extra);
    let out = aegisq(&args);
    assert_eq!(out.status.code(), Some(1), "{body}: {}", stderr(&out));
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    let mine: Vec<_> = doc["results"].as_array().unwrap().iter().filter(|r| r["provider"] == "external:scripted").collect();
    assert!(!mine.is_empty());
    assert!(mine.iter().all(|r| r["verdict"] == "fail"), "{body}");
    assert!(stderr(&out).contains("the --provider-cmd provider stopped"), "{}", stderr(&out));
    out
}

#[cfg(unix)]
#[test]
fn a_crashing_helper_exits_1() {
    let out = fails_the_run("read -r line\nexit 3", &[]);
    assert!(stderr(&out).contains("exit status: 3"), "{}", stderr(&out));
}

#[cfg(unix)]
#[test]
fn a_hanging_helper_exits_1_after_the_timeout() {
    let started = Instant::now();
    let out = fails_the_run("read -r line\nexec sleep 60", &["--provider-timeout", "1"]);
    assert!(stderr(&out).contains("no response within 1 s"), "{}", stderr(&out));
    assert!(started.elapsed() < Duration::from_secs(30), "{:?}", started.elapsed());
}

#[cfg(unix)]
#[test]
fn malformed_and_oversized_lines_exit_1() {
    fails_the_run("while read -r line; do echo '{\"id\":1,\"ok\":true}'; done", &[]);
    fails_the_run("read -r line\nhead -c 1100000 /dev/zero | tr '\\0' 'a'\necho\nexec sleep 60", &[]);
}

/// A helper that answers every request `unsupported` was not tested; the
/// passes of the built-in provider beside it do not count for it (review of
/// 2026-12-23, U78-F10).
#[cfg(unix)]
#[test]
fn a_helper_that_supports_nothing_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let body = "i=1\nwhile read -r line; do echo \"{\\\"id\\\":$i,\\\"unsupported\\\":true,\\\"reason\\\":\\\"no\\\"}\"; i=$((i+1)); done";
    let helper = script(dir.path(), body);
    let args = ["bench", "kat", "--provider", "rustcrypto", "--provider-cmd", "/bin/sh", "--provider-arg", helper.to_str().unwrap()];
    let out = aegisq(&args);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("no known-answer test ran for the provider external:scripted"), "{}", stderr(&out));
    // The report is written before the error, with every case as a skip.
    assert!(String::from_utf8_lossy(&out.stdout).contains("0 failed"));
}

#[cfg(unix)]
#[test]
fn a_usage_error_starts_no_helper() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("ran");
    let helper = dir.path().join("helper.sh");
    std::fs::write(&helper, format!("#!/bin/sh\ntouch '{}'\n", marker.display())).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
    let out = aegisq(&["bench", "kat", "--provider", "no-such", "--provider-cmd", helper.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    let out =
        aegisq(&["bench", "kat", "--vectors", dir.path().join("missing").to_str().unwrap(), "--provider-cmd", helper.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    std::thread::sleep(Duration::from_millis(100));
    assert!(!marker.exists(), "the helper was started");
}

#[test]
fn a_program_that_cannot_start_is_a_usage_error() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("no-such-helper");
    let out = aegisq(&["bench", "kat", "--provider-cmd", missing.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(out.stdout.is_empty());
    assert!(stderr(&out).contains("cannot start --provider-cmd"), "{}", stderr(&out));
}

#[test]
fn provider_flags_need_provider_cmd() {
    for args in [&["--provider-arg", "x"][..], &["--provider-timeout", "5"]] {
        let mut all = vec!["bench", "kat"];
        all.extend_from_slice(args);
        let out = aegisq(&all);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(stderr(&out).contains("--provider-cmd"), "{}", stderr(&out));
    }
    for bad in ["0", "3601", "x"] {
        let out = aegisq(&["bench", "kat", "--provider-cmd", "/bin/true", "--provider-timeout", bad]);
        assert_eq!(out.status.code(), Some(2), "{bad}");
    }
}
