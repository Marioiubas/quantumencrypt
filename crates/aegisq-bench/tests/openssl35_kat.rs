//! OpenSSL 3.5 as an out-of-process KAT provider (docs/PLAN_1.0.md, 04-09).
//!
//! tools/providers/openssl35/harness.c answers the provider protocol
//! (docs/PROVIDER_PROTOCOL.md) with OpenSSL's EVP API only. These tests build
//! it against the pinned OpenSSL 3.5 (cargo xtask openssl-build) with
//! `cargo xtask openssl-harness`, once normally and once with
//! AddressSanitizer and UndefinedBehaviorSanitizer, and check that:
//!
//! - the embedded ML-KEM, ML-DSA and SLH-DSA subsets pass, or skip with the
//!   reason recorded in tools/providers/openssl35/README.md (pre-hash only);
//! - with altered expected values every case that passed fails (negative
//!   control);
//! - the sanitised build gives the same verdicts and exits cleanly with no
//!   sanitizer report;
//! - malformed, oversized and out-of-range requests get an `error` answer and
//!   the harness keeps serving, in both builds.
//!
//! The OpenSSL build is found from `AEGISQ_OPENSSL35` (`<prefix>/bin/openssl`,
//! as for tests/interop_openssl.rs). Skipped when it is unset, unless
//! `AEGISQ_REQUIRE_OPENSSL35=1` (the CI interop-openssl35 job sets it).

use aegisq_bench::acvp::VectorSet;
use aegisq_bench::kat::{run, CaseResult, KatReport, Verdict};
use aegisq_bench::provider::Provider;
use aegisq_bench::providers::external::{External, Transport};
use serde_json::Value;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(120);

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The `version` pinned in the `[openssl]` table of tools/interop/PINS.toml.
fn pinned_version() -> String {
    let pins = std::fs::read_to_string(repo_root().join("tools/interop/PINS.toml")).unwrap();
    let mut in_table = false;
    for line in pins.lines().map(str::trim) {
        if line.starts_with('[') {
            in_table = line == "[openssl]";
        } else if let Some(v) = line.strip_prefix("version").map(str::trim_start).and_then(|r| r.strip_prefix('=')) {
            if in_table {
                return v.trim().trim_matches('"').to_string();
            }
        }
    }
    panic!("no [openssl] version in tools/interop/PINS.toml");
}

/// The OpenSSL prefix from `AEGISQ_OPENSSL35` (`<prefix>/bin/openssl`), `None`
/// to skip, or why the tests cannot run when `AEGISQ_REQUIRE_OPENSSL35=1`.
fn gate(var: Option<OsString>, required: bool) -> Result<Option<PathBuf>, String> {
    match var.filter(|v| !v.is_empty()) {
        Some(v) => {
            let bin = PathBuf::from(v);
            match bin.parent().and_then(Path::parent) {
                Some(prefix) if bin.file_name().is_some_and(|n| n == "openssl") => Ok(Some(prefix.to_path_buf())),
                _ => Err(format!("AEGISQ_OPENSSL35 must be <prefix>/bin/openssl, got {}", bin.display())),
            }
        }
        None if required => {
            Err("AEGISQ_REQUIRE_OPENSSL35=1 but AEGISQ_OPENSSL35 is not set (build it with cargo xtask openssl-build)".into())
        }
        None => Ok(None),
    }
}

#[test]
fn gate_skips_only_when_not_required() {
    assert_eq!(gate(None, false), Ok(None));
    assert_eq!(gate(Some("".into()), false), Ok(None));
    assert!(gate(None, true).is_err());
    assert!(gate(Some("".into()), true).is_err());
    assert_eq!(gate(Some("/x/bin/openssl".into()), true), Ok(Some("/x".into())));
    assert!(gate(Some("/x/bin/not-openssl".into()), false).is_err());
}

fn prefix() -> Option<PathBuf> {
    let required = std::env::var("AEGISQ_REQUIRE_OPENSSL35").is_ok_and(|v| v == "1");
    match gate(std::env::var_os("AEGISQ_OPENSSL35"), required) {
        Ok(Some(p)) => Some(p),
        Ok(None) => {
            eprintln!("skipping the OpenSSL 3.5 KAT harness tests: AEGISQ_OPENSSL35 is not set");
            None
        }
        Err(e) => panic!("{e}"),
    }
}

/// Build the harness with `cargo xtask openssl-harness`, once per test
/// binary and variant, under the target directory. The xtask is built in a
/// target directory of its own: the outer cargo may still hold the lock on
/// this one.
fn build(prefix: &Path, sanitize: bool) -> PathBuf {
    static PLAIN: OnceLock<PathBuf> = OnceLock::new();
    static SANITIZED: OnceLock<PathBuf> = OnceLock::new();
    let cell = if sanitize { &SANITIZED } else { &PLAIN };
    cell.get_or_init(|| {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("openssl35-kat");
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join(if sanitize { "openssl35-kat-asan" } else { "openssl35-kat" });
        let mut cmd = Command::new(env!("CARGO"));
        cmd.args(["run", "--locked", "-q", "--manifest-path"])
            .arg(repo_root().join("Cargo.toml"))
            .args(["-p", "xtask", "--", "openssl-harness"])
            .env("CARGO_TARGET_DIR", Path::new(env!("CARGO_TARGET_TMPDIR")).join("xtask-target"));
        if sanitize {
            cmd.arg("--sanitize");
        }
        let out = cmd.arg("--out").arg(&exe).arg(prefix).output().expect("run cargo xtask openssl-harness");
        assert!(
            out.status.success(),
            "cargo xtask openssl-harness failed:\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        exe
    })
    .clone()
}

/// Whether LeakSanitizer runs. Apple's clang has no leak detection, and its
/// AddressSanitizer aborts at startup when `detect_leaks=1` is asked for, so
/// on macOS leaks are not checked; the Linux gate of record checks them.
const LEAKS_DETECTED: bool = !cfg!(target_os = "macos");

/// The exit statuses `sanitizer_env` gives a sanitizer report (ASan 86,
/// UBSan 87, LSan 88). A program that dies any other way, for example by
/// aborting before it starts, is not a report.
const SANITIZER_EXIT_CODES: [i32; 3] = [86, 87, 88];

/// Sanitizer settings for the `--sanitize` build: any report ends the
/// process with a failure status and is written under `log`'s directory.
/// AddressSanitizer and LeakSanitizer write to `log.<pid>`; UBSan, when
/// combined with ASan, still writes to stderr, so stderr goes to
/// `<log>-stderr` (the harness writes nothing there when all is well).
fn sanitizer_env(cmd: &mut Command, log: &Path) {
    let stderr = std::fs::File::create(format!("{}-stderr", log.display())).unwrap();
    let log = log.display();
    cmd.env(
        "ASAN_OPTIONS",
        format!("detect_leaks={}:halt_on_error=1:abort_on_error=0:exitcode=86:log_path={log}", u8::from(LEAKS_DETECTED)),
    )
    .env("UBSAN_OPTIONS", format!("halt_on_error=1:print_stacktrace=1:exitcode=87:log_path={log}"))
    .env("LSAN_OPTIONS", format!("exitcode=88:log_path={log}"))
    .stderr(stderr);
}

fn rows<'a>(r: &'a KatReport, set: &'a str, op: &'a str) -> impl Iterator<Item = &'a CaseResult> + 'a {
    r.results.iter().filter(move |c| c.vector_set == set && c.operation == op)
}

/// The verdicts the harness must give on the embedded subset: everything
/// passes except pre-hash signing and verification, which OpenSSL 3.5 does
/// not implement and which skip with that reason.
fn check_embedded(r: &KatReport) {
    let t = r.totals();
    assert_eq!(t.fail, 0, "{:#?}", r.failures().collect::<Vec<_>>());
    for c in &r.results {
        match &c.verdict {
            Verdict::Pass => assert!(!c.operation.contains("pre-hash"), "{} {} passed", c.vector_set, c.operation),
            Verdict::Skip(why) => {
                assert!(c.operation.contains("pre-hash"), "{} {} {} skipped: {why}", c.vector_set, c.operation, c.parameter_set);
                let name = if c.vector_set.starts_with("ML-DSA") { "HashML-DSA" } else { "HashSLH-DSA" };
                assert!(why.contains(name) && why.contains("OpenSSL"), "{why}");
            }
            Verdict::Fail(_) => unreachable!(),
        }
    }
    // Every operation of every algorithm ran, for every parameter set in
    // the subset.
    let ran = |set: &str, op: &str| {
        let v: Vec<_> = rows(r, set, op).collect();
        assert!(!v.is_empty() && v.iter().all(|c| c.verdict == Verdict::Pass), "{set} {op}: {v:?}");
        v.iter().map(|c| c.parameter_set.clone()).collect::<BTreeSet<_>>()
    };
    let kem = BTreeSet::from(["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"].map(String::from));
    assert_eq!(ran("ML-KEM keyGen", "keyGen"), kem);
    for op in ["encapsulation", "decapsulation", "encapsulationKeyCheck", "decapsulationKeyCheck"] {
        assert_eq!(ran("ML-KEM encapDecap", op), kem, "{op}");
    }
    let dsa = BTreeSet::from(["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"].map(String::from));
    assert_eq!(ran("ML-DSA keyGen", "keyGen"), dsa);
    for op in ["external", "internal", "external-mu"] {
        for mode in ["deterministic", "hedged"] {
            assert_eq!(ran("ML-DSA sigGen", &format!("sigGen {op} {mode}")), dsa, "{op} {mode}");
        }
        assert_eq!(ran("ML-DSA sigVer", &format!("sigVer {op}")), dsa, "{op}");
    }
    assert_eq!(ran("SLH-DSA keyGen", "keyGen").len(), 8);
    for op in ["external", "internal"] {
        for mode in ["deterministic", "hedged"] {
            assert!(ran("SLH-DSA sigGen", &format!("sigGen {op} {mode}")).len() >= 6, "{op} {mode}");
        }
        assert!(ran("SLH-DSA sigVer", &format!("sigVer {op}")).len() >= 6, "{op}");
    }
    // Rejections are answers, not errors: the invalid keys and signatures in
    // the subset come back as accepted/valid = false and so pass.
    assert!(t.pass >= 140, "{t:?}");
}

#[test]
fn openssl35_passes_the_embedded_subsets_or_skips_with_reasons() {
    let Some(prefix) = prefix() else { return };
    let exe = build(&prefix, false);
    let ext = External::spawn(&exe, &[], TIMEOUT).expect("start the harness");
    assert_eq!(ext.name(), "external:openssl35");
    let pin = pinned_version();
    assert!(ext.about().contains(&format!("OpenSSL {pin} ")), "{} (pinned {pin})", ext.about());
    let r = run(&aegisq_bench::embedded(), &[&ext]);
    assert_eq!(ext.stopped(), None);
    check_embedded(&r);
}

/// The expected output to alter for a result: the last one the operation
/// compares, so a missed comparison shows.
fn field(set: &VectorSet, function: Option<&str>) -> &'static str {
    match (set.algorithm.as_str(), set.mode.as_str(), function) {
        ("ML-KEM", "keyGen", _) => "dk",
        ("ML-KEM", "encapDecap", Some("encapsulation" | "decapsulation")) => "k",
        ("ML-DSA" | "SLH-DSA", "keyGen", _) => "sk",
        ("ML-DSA" | "SLH-DSA", "sigGen", _) => "signature",
        _ => "testPassed",
    }
}

fn tamper(v: &mut Value) {
    match v {
        Value::Bool(b) => *b = !*b,
        Value::String(s) => {
            let last = s.pop().expect("non-empty hex");
            s.push(if last == '0' { '1' } else { '0' });
        }
        other => panic!("cannot tamper with {other}"),
    }
}

#[test]
fn negative_control_through_openssl35_fails_every_altered_case() {
    let Some(prefix) = prefix() else { return };
    let exe = build(&prefix, false);
    let ext = External::spawn(&exe, &[], TIMEOUT).unwrap();
    let sets = aegisq_bench::embedded();
    let before = run(&sets, &[&ext]);
    let passed: Vec<&CaseResult> = before.results.iter().filter(|r| r.verdict == Verdict::Pass).collect();
    assert!(passed.len() >= 140, "too few passing cases for a useful control: {}", passed.len());

    let mut altered = sets.clone();
    for (_, set) in &mut altered {
        let snapshot = set.clone();
        for g in &mut set.groups {
            let f = field(&snapshot, g.function.as_deref());
            for t in &mut g.tests {
                let tc = t["tcId"].as_u64().unwrap();
                if passed.iter().any(|r| r.vector_set == snapshot.label() && r.tg_id == g.tg_id && r.tc_id == tc) {
                    tamper(t.get_mut(f).unwrap_or_else(|| panic!("{} tc {tc}: no {f}", snapshot.label())));
                }
            }
        }
    }
    let after = run(&altered, &[&ext]);
    assert_eq!(ext.stopped(), None, "the harness must keep running through the control");
    let mut ops = BTreeSet::new();
    for r in &passed {
        let a = after.results.iter().find(|a| a.vector_set == r.vector_set && a.tg_id == r.tg_id && a.tc_id == r.tc_id).unwrap();
        assert!(matches!(a.verdict, Verdict::Fail(_)), "{} {} tc {} still {:?}", a.vector_set, a.operation, a.tc_id, a.verdict);
        ops.insert((r.vector_set.clone(), r.operation.clone()));
    }
    // The control reaches every operation that passed.
    let passing_ops: BTreeSet<_> = passed.iter().map(|r| (r.vector_set.clone(), r.operation.clone())).collect();
    assert_eq!(ops, passing_ops);
    assert!(ops.len() >= 20, "{ops:?}");
}

// ---------------------------------------------------------------------------
// Raw access to a harness process, for the sanitised build and for requests
// AegisQ itself never sends.
// ---------------------------------------------------------------------------

/// A harness process spoken to line by line, with a deadline per response.
struct Harness {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<std::io::Result<String>>,
}

impl Harness {
    fn start(exe: &Path, sanitizer_log: Option<&Path>) -> Harness {
        let mut cmd = Command::new(exe);
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit());
        if let Some(log) = sanitizer_log {
            sanitizer_env(&mut cmd, log);
        }
        let mut child = cmd.spawn().expect("start the harness");
        let stdout = child.stdout.take().unwrap();
        let (tx, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let stdin = child.stdin.take();
        Harness { child, stdin, lines }
    }

    fn send(&mut self, bytes: &[u8]) -> Result<String, String> {
        let stdin = self.stdin.as_mut().ok_or("stdin closed")?;
        stdin.write_all(bytes).and_then(|()| stdin.flush()).map_err(|e| format!("write: {e}"))?;
        match self.lines.recv_timeout(TIMEOUT) {
            Ok(Ok(line)) => Ok(line),
            Ok(Err(e)) => Err(format!("read: {e}")),
            Err(e) => Err(format!("no response: {e}")),
        }
    }

    fn request(&mut self, line: &str) -> Value {
        let reply = self.send(format!("{line}\n").as_bytes()).unwrap_or_else(|e| panic!("{line:.200}: {e}"));
        serde_json::from_str(&reply).unwrap_or_else(|e| panic!("{line:.200}: {e}: {reply:.200}"))
    }

    /// Close stdin and wait for the exit status.
    fn finish(mut self) -> std::process::ExitStatus {
        drop(self.stdin.take());
        let deadline = Instant::now() + TIMEOUT;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "the harness did not exit after its input closed");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// The protocol over a shared [`Harness`]: the test takes the process back
/// once External is done with it, to close its input and check its exit.
struct Shared(Arc<Mutex<Option<Harness>>>);

impl Transport for Shared {
    fn exchange(&mut self, request: &str) -> Result<String, String> {
        let mut h = self.0.lock().unwrap_or_else(|e| e.into_inner());
        h.as_mut().ok_or("the harness was taken back")?.send(format!("{request}\n").as_bytes())
    }
}

/// Non-empty sanitizer output written under `dir` by a process started with
/// [`sanitizer_env`] and `log` = `<dir>/san`: `san.<pid>` and `san-stderr`.
fn sanitizer_reports(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with("san"))
        .map(|e| std::fs::read_to_string(e.path()).unwrap_or_else(|e| format!("unreadable: {e}")))
        .filter(|s| !s.trim().is_empty())
        .collect()
}

/// (vector set, operation, parameter set, tg, tc, verdict), without the provider.
fn verdicts(r: &KatReport) -> Vec<(String, String, String, u64, u64, Verdict)> {
    r.results
        .iter()
        .map(|c| (c.vector_set.clone(), c.operation.clone(), c.parameter_set.clone(), c.tg_id, c.tc_id, c.verdict.clone()))
        .collect()
}

#[test]
fn the_sanitized_build_runs_the_embedded_set_without_reports() {
    let Some(prefix) = prefix() else { return };
    let plain = build(&prefix, false);
    let asan = build(&prefix, true);
    let logs = tempfile::tempdir().unwrap();
    let log = logs.path().join("san");

    let slot = Arc::new(Mutex::new(Some(Harness::start(&asan, Some(&log)))));
    let ext = External::with_transport("openssl35-kat-asan", Box::new(Shared(slot.clone())));
    assert_eq!(ext.name(), "external:openssl35", "{:?}", ext.stopped());
    let sets = aegisq_bench::embedded();
    let sanitized = run(&sets, &[&ext]);
    assert_eq!(ext.stopped(), None);
    drop(ext);
    let status = slot.lock().unwrap().take().unwrap().finish();
    assert!(status.success(), "sanitised harness exited with {status}: {:?}", sanitizer_reports(logs.path()));
    assert_eq!(sanitizer_reports(logs.path()), Vec::<String>::new());

    check_embedded(&sanitized);
    let normal = run(&sets, &[&External::spawn(&plain, &[], TIMEOUT).unwrap()]);
    assert_eq!(verdicts(&sanitized), verdicts(&normal));
}

/// Requests AegisQ never sends: each gets one `error` line, with the request's
/// id when it could be read, and the harness keeps serving.
fn malformed_requests(exe: &Path, sanitizer_log: Option<&Path>) -> std::process::ExitStatus {
    let mut h = Harness::start(exe, sanitizer_log);
    let hello = r#"{"protocol":1,"id":0,"op":"hello","inputs":{}}"#;
    let v = h.request(hello);
    assert_eq!(v["outputs"]["name"], "openssl35", "{v}");

    let error = |h: &mut Harness, line: &str, id: u64, needle: &str| {
        let v = h.request(line);
        let obj = v.as_object().unwrap_or_else(|| panic!("{v}"));
        assert_eq!(obj.keys().collect::<BTreeSet<_>>(), BTreeSet::from([&"id".to_string(), &"error".to_string()]), "{line:.200}: {v}");
        assert_eq!(v["id"], id, "{line:.200}: {v}");
        let msg = v["error"].as_str().unwrap();
        assert!(msg.contains(needle), "{line:.200}: {msg}");
    };
    let k768 = "ML-KEM-768";
    let z = "00".repeat(32);
    for (line, id, needle) in [
        ("not json".to_string(), 0, "malformed request"),
        ("".to_string(), 0, "malformed request"),
        ("[]".to_string(), 0, "malformed request"),
        (r#"{"protocol":1,"id":3,"op":"hello","inputs":{}} trailing"#.to_string(), 3, "malformed request"),
        (r#"{"protocol":1,"id":4,"op":"hello","inputs":{},"extra":1}"#.to_string(), 4, "unknown field"),
        (r#"{"protocol":1,"id":5,"id":6,"op":"hello","inputs":{}}"#.to_string(), 5, "duplicate"),
        (r#"{"protocol":2,"id":7,"op":"hello","inputs":{}}"#.to_string(), 7, "protocol"),
        (r#"{"protocol":1,"id":8,"op":"hello"}"#.to_string(), 8, "inputs"),
        (r#"{"protocol":1,"id":-1,"op":"hello","inputs":{}}"#.to_string(), 0, "malformed request"),
        (r#"{"protocol":1,"id":18446744073709551616,"op":"hello","inputs":{}}"#.to_string(), 0, "malformed request"),
        (r#"{"protocol":1,"id":9,"op":"hello","inputs":{"a":1}}"#.to_string(), 9, "malformed request"),
        (r#"{"protocol":1,"id":10,"op":"hello","inputs":{"a":"\u0000"}}"#.to_string(), 10, "malformed request"),
        ("{\"protocol\":1,\"id\":11,\"op\":\"hel\0lo\",\"inputs\":{}}".to_string(), 11, "malformed request"),
        (format!(r#"{{"protocol":1,"id":12,"op":"ml_kem_keygen","param":"{k768}","inputs":{{"d":"{z}"}}}}"#), 12, "missing input \"z\""),
        (format!(r#"{{"protocol":1,"id":13,"op":"ml_kem_keygen","param":"{k768}","inputs":{{"d":"zz","z":"{z}"}}}}"#), 13, "hex"),
        (format!(r#"{{"protocol":1,"id":14,"op":"ml_kem_keygen","param":"{k768}","inputs":{{"d":"0","z":"{z}"}}}}"#), 14, "hex"),
        (format!(r#"{{"protocol":1,"id":15,"op":"ml_kem_keygen","param":"{k768}","inputs":{{"d":"00","z":"{z}"}}}}"#), 15, "32 bytes"),
        (
            format!(r#"{{"protocol":1,"id":16,"op":"ml_kem_encaps","param":"{k768}","inputs":{{"ek":"00","m":"{z}"}}}}"#),
            16,
            "encapsulation key",
        ),
        (
            format!(r#"{{"protocol":1,"id":17,"op":"ml_kem_decaps","param":"{k768}","inputs":{{"dk":"0011","c":"00"}}}}"#),
            17,
            "decapsulation key",
        ),
        (
            r#"{"protocol":1,"id":18,"op":"slh_dsa_keygen","param":"SLH-DSA-SHA2-128f","inputs":{"sk_seed":"00","sk_prf":"00","pk_seed":"00"}}"#
                .to_string(),
            18,
            "16 bytes",
        ),
        (
            r#"{"protocol":1,"id":19,"op":"ml_dsa_sign","param":"ML-DSA-44","inputs":{"sk":"00","interface":"sideways","message":"","context":""}}"#
                .to_string(),
            19,
            "interface",
        ),
        (
            r#"{"protocol":1,"id":20,"op":"ml_dsa_keygen","param":"ML-DSA-44","inputs":{"seed":"00","seed2":"00"}}"#.to_string(),
            20,
            "unexpected input",
        ),
    ] {
        error(&mut h, &line, id, needle);
    }

    // Unknown operations and parameter sets are unsupported, not errors.
    let v = h.request(r#"{"protocol":1,"id":30,"op":"frobnicate","inputs":{}}"#);
    assert_eq!(v["unsupported"], true, "{v}");
    let v = h.request(r#"{"protocol":1,"id":31,"op":"ml_kem_keygen","param":"ML-KEM-9999","inputs":{"d":"","z":""}}"#);
    assert_eq!(v["unsupported"], true, "{v}");
    assert!(v["reason"].as_str().unwrap().contains("ML-KEM-9999"), "{v}");

    // A line longer than the 16 MiB limit is discarded whole and answered
    // with an error (id unknown); the next request is served normally.
    let mut long = br#"{"protocol":1,"id":40,"op":"hello","inputs":{"x":""#.to_vec();
    long.resize(long.len() + (16 << 20) + 10, b'a');
    long.extend_from_slice(b"\"}}\n");
    let reply: Value = serde_json::from_str(&h.send(&long).unwrap()).unwrap();
    assert_eq!(reply["id"], 0, "{reply}");
    assert!(reply["error"].as_str().unwrap().contains("16 MiB"), "{reply}");

    // The harness's own text is escaped: a quote and a control character in
    // the operation name come back as valid JSON.
    let v = h.request(r#"{"protocol":1,"id":41,"op":"a\"b\u0001c","inputs":{}}"#);
    assert_eq!(v["unsupported"], true, "{v}");

    let v = h.request(r#"{"protocol":1,"id":42,"op":"hello","inputs":{}}"#);
    assert_eq!(v["id"], 42);
    assert_eq!(v["ok"], true, "{v}");
    h.finish()
}

#[test]
fn malformed_requests_get_an_error_and_the_harness_keeps_serving() {
    let Some(prefix) = prefix() else { return };
    let status = malformed_requests(&build(&prefix, false), None);
    assert!(status.success(), "{status}");
}

#[test]
fn malformed_requests_leave_no_sanitizer_report() {
    let Some(prefix) = prefix() else { return };
    let logs = tempfile::tempdir().unwrap();
    let status = malformed_requests(&build(&prefix, true), Some(&logs.path().join("san")));
    let reports = sanitizer_reports(logs.path());
    assert!(status.success(), "{status}: {reports:?}");
    assert_eq!(reports, Vec::<String>::new());
}

/// Negative control for the two sanitizer tests above: with the same compiler
/// flags as `cargo xtask openssl-harness --sanitize` and the same sanitizer settings, a leak (not
/// on macOS, see `LEAKS_DETECTED`), a heap overflow and signed overflow are
/// each seen (a sanitizer exit status and a report in the log), so "no report" means the run was clean, not that
/// reports went unnoticed.
#[test]
fn the_sanitizer_settings_catch_a_deliberate_bug() {
    if prefix().is_none() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    for (name, body) in [
        ("leak", "char *p = malloc(64); p[0] = (char)argc; p = 0; return 0;"),
        ("overflow", "char *p = malloc(8); p[argc + 8] = 1; int r = p[0]; free(p); return r;"),
        ("ub", "int x = INT_MAX; x += argc; return x == 0;"),
    ] {
        let src = dir.path().join(format!("{name}.c"));
        let program = format!("#include <limits.h>\n#include <stdlib.h>\nint main(int argc, char **argv) {{ (void)argv; {body} }}\n");
        std::fs::write(&src, program).unwrap();
        let exe = dir.path().join(name);
        let cc = std::env::var("CC").unwrap_or_else(|_| "cc".into());
        let out = Command::new(cc)
            .args(["-O1", "-g", "-fno-omit-frame-pointer", "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-o"])
            .arg(&exe)
            .arg(&src)
            .output()
            .unwrap();
        assert!(out.status.success(), "{name}: {}", String::from_utf8_lossy(&out.stderr));
        let logs = dir.path().join(format!("{name}-logs"));
        std::fs::create_dir(&logs).unwrap();
        let mut cmd = Command::new(&exe);
        sanitizer_env(&mut cmd, &logs.join("san"));
        let status = cmd.stdin(Stdio::null()).stdout(Stdio::null()).status().unwrap();
        if name == "leak" && !LEAKS_DETECTED {
            // No leak detection here: the program must run to a clean exit.
            assert!(status.success(), "{name}: {status:?}");
            continue;
        }
        assert!(
            status.code().is_some_and(|c| SANITIZER_EXIT_CODES.contains(&c)),
            "{name}: a deliberate bug went unnoticed, or the program died without a sanitizer report: {status:?}"
        );
        let reports = sanitizer_reports(&logs);
        let reported = |r: &String| r.contains("Sanitizer") || r.contains("runtime error:");
        assert!(reports.iter().any(reported), "{name}: no report in the log: {reports:?}");
    }
}

/// The harness refuses arguments (exit 2). It also refuses to start on a
/// libcrypto older than 3.5, which the rpath build cannot load here.
#[test]
fn the_harness_takes_no_arguments() {
    let Some(prefix) = prefix() else { return };
    let out = Command::new(build(&prefix, false)).arg("--help").stdin(Stdio::null()).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("usage"));
}
