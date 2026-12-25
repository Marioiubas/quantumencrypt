//! `diff --require-signed` over reports made and signed here: what the
//! signatures and the declared times show, and what they do not (C2b-2 to
//! C2b-4, C2b-6, C2b-7, C2b-10). The fixtures of `attest_cli.rs` come from
//! `ssh-keygen`; these signatures are put together from the SSHSIG format
//! with a throwaway key.

#![cfg(feature = "experimental-signing")]

use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::Value;
use sha2::Digest;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const WHO: &str = "ci@example.test";
/// TEST ONLY: nobody's key.
const SEED: [u8; 32] = [7; 32];

fn aegisq_at(epoch: u64, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aegisq")).args(args).env("SOURCE_DATE_EPOCH", epoch.to_string()).output().expect("run aegisq")
}

fn aegisq(args: &[&str]) -> Output {
    aegisq_at(0, args)
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn field(b: &[u8]) -> Vec<u8> {
    [&(b.len() as u32).to_be_bytes()[..], b].concat()
}

fn public_key() -> Vec<u8> {
    [field(b"ssh-ed25519"), field(SigningKey::from_bytes(&SEED).verifying_key().as_bytes())].concat()
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// The SSHSIG signature of `bytes`, as `ssh-keygen -Y sign` writes it.
fn sshsig(bytes: &[u8]) -> String {
    let common = [field(b"aegisq-report"), field(b""), field(b"sha512")].concat();
    let signed = [b"SSHSIG", &common[..], &field(&sha2::Sha512::digest(bytes))].concat();
    let signature = [field(b"ssh-ed25519"), field(&SigningKey::from_bytes(&SEED).sign(&signed).to_bytes())].concat();
    let blob = [b"SSHSIG", &1u32.to_be_bytes()[..], &field(&public_key()), &common, &field(&signature)].concat();
    let text = b64(&blob);
    let lines: Vec<&str> = text.as_bytes().chunks(70).map(|c| std::str::from_utf8(c).unwrap()).collect();
    format!("-----BEGIN SSH SIGNATURE-----\n{}\n-----END SSH SIGNATURE-----\n", lines.join("\n"))
}

fn sha256(bytes: &[u8]) -> String {
    sha2::Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// A directory with a source tree, signed reports and allowed signers.
struct Bench(tempfile::TempDir);

/// 2026-01-01T00:00:00Z, and a day.
const T0: u64 = 1_767_225_600;
const DAY: u64 = 86_400;

impl Bench {
    fn new() -> Self {
        let b = Bench(tempfile::tempdir().unwrap());
        std::fs::create_dir(b.at("app")).unwrap();
        std::fs::write(b.at("signers"), format!("{WHO} ssh-ed25519 {}\n", b64(&public_key()))).unwrap();
        b
    }

    fn at(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn path(&self, name: &str) -> String {
        self.at(name).to_str().unwrap().to_string()
    }

    /// Scan a tree whose `a.py` is `source`, and sign the report.
    fn scan(&self, name: &str, epoch: u64, source: &str, flags: &[&str]) {
        std::fs::write(self.at("app/a.py"), source).unwrap();
        let kind = if name.contains("cbom") { "--cbom" } else { "--json" };
        let out = aegisq_at(epoch, &[&["scan", &self.path("app"), kind, &self.path(name)], flags].concat());
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        self.sign(name);
    }

    fn sign(&self, name: &str) {
        let bytes = std::fs::read(self.at(name)).unwrap();
        std::fs::write(self.at(&format!("{name}.sig")), sshsig(&bytes)).unwrap();
    }

    fn sha256(&self, name: &str) -> String {
        sha256(&std::fs::read(self.at(name)).unwrap())
    }

    /// `diff --require-signed --fail-on-new low`.
    fn diff(&self, before: &str, after: &str, more: &[&str]) -> Output {
        let (b, a, s) = (self.path(before), self.path(after), self.path("signers"));
        let args = ["diff", &b, &a, "--require-signed", "--allowed-signers", &s, "--signer", WHO, "--fail-on-new", "low"];
        aegisq(&[&args[..], more].concat())
    }
}

/// Exit 2, no diff, and a reason with `why`.
fn assert_refused(out: &Output, why: &str) {
    assert_eq!(out.status.code(), Some(2), "stdout: {}\nstderr: {}", stdout(out), stderr(out));
    assert!(out.stdout.is_empty(), "no diff is printed: {}", stdout(out));
    assert!(stderr(out).contains(why), "no {why:?} in: {}", stderr(out));
}

const CLEAN: &str = "x = 1\n";
const MD5: &str = "import hashlib\nhashlib.md5(password)\n";

/// Three scans on three days; the second is offered where the third belongs.
#[test]
fn an_older_report_passes_only_with_a_note_or_is_refused() {
    let b = Bench::new();
    b.scan("r0.json", T0, CLEAN, &[]);
    b.scan("r1.json", T0 + DAY, CLEAN, &[]);
    b.scan("r2.json", T0 + 2 * DAY, MD5, &[]);
    assert_eq!(b.diff("r0.json", "r2.json", &[]).status.code(), Some(1), "the new finding");
    // The signatures and times fit, so this passes, and says what it does
    // not show.
    let stale = b.diff("r0.json", "r1.json", &[]);
    assert_eq!(stale.status.code(), Some(0), "{}", stderr(&stale));
    assert!(stderr(&stale).contains("nothing shows that the later input is the latest report"), "{}", stderr(&stale));
    let latest = b.sha256("r2.json");
    assert_refused(&b.diff("r0.json", "r1.json", &["--after-sha256", &latest]), "--after-sha256");
    assert_refused(&b.diff("r0.json", "r1.json", &["--after-not-before", "2026-01-03T00:00:00Z"]), "--after-not-before");
    // The same moment in another time zone.
    assert_refused(&b.diff("r0.json", "r1.json", &["--after-not-before", "2026-01-03T01:00:00+01:00"]), "--after-not-before");
    let upper = latest.to_uppercase();
    for more in [&["--after-sha256", &latest][..], &["--after-sha256", &upper], &["--after-not-before", "2026-01-03T00:00:00Z"]] {
        let out = b.diff("r0.json", "r2.json", more);
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
        assert!(!stderr(&out).contains("nothing shows that the later"), "{}", stderr(&out));
    }
    // Values that mean nothing, and that the errors do not repeat.
    for more in [["--after-sha256", "1234zz"], ["--after-not-before", "yesterday"], ["--subject", " app"]] {
        let out = b.diff("r0.json", "r2.json", &more);
        assert_refused(&out, more[0]);
        assert!(!stderr(&out).contains(more[1]), "{}", stderr(&out));
    }
    // Without signatures there is nothing they could rest on.
    for more in [["--after-sha256", &latest[..]], ["--after-not-before", "2026-01-03T00:00:00Z"], ["--subject", "app"]] {
        let out = aegisq(&["diff", &b.path("r0.json"), &b.path("r2.json"), more[0], more[1]]);
        assert_eq!(out.status.code(), Some(2), "{more:?}");
    }
}

/// V5-1: a report from before the fix, in the place of the baseline, hides
/// that a finding is back. Every format says so, unless the baseline is named.
#[test]
fn an_older_baseline_passes_only_with_a_note_or_is_refused() {
    let b = Bench::new();
    b.scan("old.json", T0, MD5, &[]);
    b.scan("fixed.json", T0 + DAY, CLEAN, &[]);
    b.scan("now.json", T0 + 2 * DAY, MD5, &[]);
    let (fixed, now) = (b.sha256("fixed.json"), b.sha256("now.json"));
    let after = ["--after-sha256", &now, "--after-not-before", "2026-01-03T00:00:00Z", "--subject", "app"];
    assert_eq!(b.diff("fixed.json", "now.json", &after).status.code(), Some(1), "the finding is back");
    const NOTE: &str = "nothing shows that the earlier input is the baseline that is meant";
    for format in ["text", "json", "markdown"] {
        let out = b.diff("old.json", "now.json", &[&after[..], &["--format", format]].concat());
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        assert!(stdout(&out).contains(NOTE) && stderr(&out).contains(NOTE), "{format}: {}", stdout(&out));
    }
    let upper = fixed.to_uppercase();
    for digest in [&fixed, &upper] {
        let named = [&after[..], &["--before-sha256", digest]].concat();
        assert_refused(&b.diff("old.json", "now.json", &named), "--before-sha256");
        let out = b.diff("fixed.json", "now.json", &named);
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
        assert!(!stdout(&out).contains(NOTE) && !stderr(&out).contains(NOTE), "{}", stderr(&out));
    }
    assert_refused(&b.diff("fixed.json", "now.json", &["--before-sha256", "12"]), "--before-sha256");
    let out = aegisq(&["diff", &b.path("fixed.json"), &b.path("now.json"), "--before-sha256", &fixed]);
    assert_eq!(out.status.code(), Some(2), "without --require-signed");
}

#[test]
fn reports_in_the_wrong_order_are_never_compared() {
    let b = Bench::new();
    b.scan("r0.json", T0, MD5, &[]);
    b.scan("r1.json", T0 + DAY, CLEAN, &[]);
    for more in [&[][..], &["--allow-unordered"], &["--allow-unordered", "--allow-subject-change"]] {
        assert_refused(&b.diff("r1.json", "r0.json", more), "an earlier time");
    }
    // Equal times show nothing, which the override accepts.
    b.scan("again.json", T0, MD5, &["--reproducible"]);
    assert_refused(&b.diff("r0.json", "again.json", &[]), "the same time");
    let out = b.diff("r0.json", "again.json", &["--allow-unordered"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    // A time that has not come yet orders nothing.
    b.scan("future.json", 4_102_444_800, CLEAN, &[]);
    let out = b.diff("r1.json", "future.json", &[]);
    assert!(stderr(&out).contains("a time in the future"), "{}", stderr(&out));
}

#[test]
fn a_subject_can_be_given_and_expected() {
    let b = Bench::new();
    b.scan("r0.json", T0, CLEAN, &["--subject", "payments"]);
    b.scan("r1.json", T0 + DAY, CLEAN, &["--subject", "payments"]);
    b.scan("ledger.json", T0 + DAY, CLEAN, &["--subject", "ledger"]);
    b.scan("r1.cbom.json", T0 + DAY, CLEAN, &["--subject", "payments"]);
    let r: Value = serde_json::from_slice(&std::fs::read(b.at("r0.json")).unwrap()).unwrap();
    assert_eq!(r["subject"], "payments");
    for after in ["r1.json", "r1.cbom.json"] {
        let out = b.diff("r0.json", after, &["--subject", "payments"]);
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        assert!(!stderr(&out).contains("only the name of the scanned directory"), "{}", stderr(&out));
    }
    assert_refused(&b.diff("r0.json", "r1.json", &["--subject", "ledger"]), "--subject");
    assert_refused(&b.diff("r0.json", "ledger.json", &["--subject", "payments"]), "--subject");
    assert_refused(&b.diff("r0.json", "ledger.json", &[]), "different subjects");
    assert_eq!(b.diff("r0.json", "ledger.json", &["--allow-subject-change"]).status.code(), Some(0));
    // The name of the directory, when nobody names one.
    b.scan("plain.json", T0 + 2 * DAY, CLEAN, &[]);
    b.scan("plain2.json", T0 + 3 * DAY, CLEAN, &[]);
    let out = b.diff("plain.json", "plain2.json", &[]);
    assert!(stderr(&out).contains("only the name of the scanned directory"), "{}", stderr(&out));
}

/// C2b-6: a subject that is cut or cleaned when a CBOM is read looked equal
/// to another one.
#[test]
fn a_subject_that_was_altered_in_reading_equals_none() {
    let b = Bench::new();
    let long = "a".repeat(2000);
    for (name, one, two) in [
        ("invisible", "pay\u{200b}ments".to_string(), "pay\u{200c}ments".to_string()),
        ("direction", "payments\u{202d}".into(), "payments\u{202e}".into()),
        ("long", format!("{long}one"), format!("{long}two")),
    ] {
        b.scan("a.cbom.json", T0, CLEAN, &[]);
        b.scan("b.cbom.json", T0 + DAY, CLEAN, &[]);
        for (file, subject) in [("a.cbom.json", &one), ("b.cbom.json", &two)] {
            let mut doc: Value = serde_json::from_slice(&std::fs::read(b.at(file)).unwrap()).unwrap();
            assert_eq!(doc["metadata"]["component"]["name"], "app");
            doc["metadata"]["component"]["name"] = subject.clone().into();
            std::fs::write(b.at(file), doc.to_string()).unwrap();
            b.sign(file);
        }
        let out = b.diff("a.cbom.json", "b.cbom.json", &[]);
        assert_eq!(out.status.code(), Some(2), "{name}: {}", stderr(&out));
        assert!(stderr(&out).contains("subject"), "{name}: {}", stderr(&out));
        let shown = b.diff("a.cbom.json", "b.cbom.json", &["--allow-subject-change"]);
        assert_eq!(shown.status.code(), Some(0), "{name}: {}", stderr(&shown));
        assert!(!format!("{}{}", stdout(&shown), stderr(&shown)).contains(['\u{200b}', '\u{200c}', '\u{202d}', '\u{202e}']), "{name}");
    }
}

/// C2b-7: the diff itself says what was checked, and what was accepted.
#[test]
fn every_format_says_what_the_signatures_show() {
    let b = Bench::new();
    b.scan("r0.json", T0, CLEAN, &[]);
    b.scan("r1.json", T0, CLEAN, &["--exclude", "gen/**"]);
    let flags = ["--allow-unordered", "--allow-incomplete"];
    let run = |format: &str| b.diff("r0.json", "r1.json", &[&flags[..], &["--format", format]].concat());
    let out = run("json");
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let d: Value = serde_json::from_slice(&out.stdout).unwrap();
    let signed = &d["signed"];
    assert_eq!(signed["review"], "UNREVIEWED");
    assert_eq!(signed["before"]["signer"], WHO);
    assert_eq!(signed["after"]["sha256"], b.sha256("r1.json").as_str());
    assert_eq!(signed["after"]["declared_time"], "2026-01-01T00:00:00Z");
    let exceptions: Vec<&str> = signed["exceptions"].as_array().unwrap().iter().map(|e| e.as_str().unwrap()).collect();
    assert_eq!(exceptions.len(), 2, "{exceptions:?}");
    for flag in flags {
        assert!(exceptions.iter().any(|e| e.starts_with(flag)), "{exceptions:?}");
    }
    assert!(signed["limits"].as_array().unwrap().iter().any(|l| l.as_str().unwrap().contains("latest report")), "{signed}");
    for format in ["text", "markdown"] {
        let text = stdout(&run(format));
        // Markdown writes the @ so that it mentions nobody.
        for part in ["UNREVIEWED", "example.test", &b.sha256("r1.json"), "allow-unordered", "allow-incomplete", "latest report"] {
            assert!(text.contains(part), "{format}: no {part:?} in\n{text}");
        }
    }
    // Without --require-signed, nothing is said.
    let plain = aegisq(&["diff", &b.path("r0.json"), &b.path("r1.json"), "--format", "json"]);
    assert!(serde_json::from_slice::<Value>(&plain.stdout).unwrap().get("signed").is_none());
}

/// C2b-10: a signed report with two readings.
#[test]
fn a_signed_report_that_repeats_a_key_is_refused() {
    let b = Bench::new();
    b.scan("r0.json", T0, CLEAN, &[]);
    b.scan("r1.json", T0 + DAY, CLEAN, &[]);
    let text = std::fs::read_to_string(b.at("r1.json")).unwrap();
    std::fs::write(b.at("r1.json"), text.replacen('{', "{\"x\": {\"secret-value\": 1, \"secret-value\": 2},", 1)).unwrap();
    b.sign("r1.json");
    let out = b.diff("r0.json", "r1.json", &[]);
    assert_refused(&out, "--require-signed");
    assert!(stderr(&out).contains("repeat") && !stderr(&out).contains("secret-value"), "{}", stderr(&out));
}

/// V5-2, V5-3: another reader may ignore the case of keys. It must not find
/// other findings, another subject or another time in what was signed.
#[test]
fn a_signed_report_with_a_key_in_another_case_is_refused() {
    let b = Bench::new();
    b.scan("r0.json", T0, CLEAN, &[]);
    b.scan("r0.cbom.json", T0, CLEAN, &[]);
    let verify = |name: &str| aegisq(&["verify", &b.path(name), "--allowed-signers", &b.path("signers"), "--signer", WHO]);
    let cases = [
        ("r1.json", "{\"Findings\": [],"),
        ("r1.json", "{\"x\": {\"Generated\": 1},"),
        ("r1.json", "{\"\u{17f}ubject\": \"other\","),
        ("r1.json", "{\"findings\": [],"),
        ("r1.cbom.json", "{\"properties\": [{\"Name\": \"x\"}],"),
        ("r1.cbom.json", "{\"annotations\": [{\"a\": 1, \"A\": 1}],"),
    ];
    for (name, start) in cases {
        b.scan(name, T0 + DAY, CLEAN, &[]);
        let before = name.replace('1', "0");
        assert_eq!(b.diff(&before, name, &[]).status.code(), Some(0));
        assert_eq!(verify(name).status.code(), Some(0));
        let text = std::fs::read_to_string(b.at(name)).unwrap();
        std::fs::write(b.at(name), text.replacen('{', start, 1)).unwrap();
        b.sign(name);
        assert_refused(&b.diff(&before, name, &[]), "readers may disagree");
        let out = verify(name);
        assert_eq!(out.status.code(), Some(1), "{start}: {}", stdout(&out));
        assert!(stderr(&out).contains("readers may disagree") && !stdout(&out).contains("verified:"), "{start}: {}", stderr(&out));
    }
    // What is no JSON has no keys, and JSON of another format has its own.
    for (name, text, code) in
        [("t.txt", "a table\n", 0), ("s.sarif", "{\"runs\": [{\"Subject\": 1}]}", 0), ("deep.json", &"[".repeat(500), 1)]
    {
        std::fs::write(b.at(name), text).unwrap();
        b.sign(name);
        assert_eq!(verify(name).status.code(), Some(code), "{name}");
    }
    assert!(stderr(&verify("deep.json")).contains("nested too deeply"));
}

/// C2b-10: a pipe in the place of the signature made the check wait for ever.
#[cfg(unix)]
#[test]
fn a_pipe_where_the_signature_is_expected_is_refused() {
    let b = Bench::new();
    b.scan("r0.json", T0, CLEAN, &[]);
    b.scan("r1.json", T0 + DAY, CLEAN, &[]);
    std::fs::remove_file(b.at("r1.json.sig")).unwrap();
    assert!(Command::new("mkfifo").arg(b.at("r1.json.sig")).status().unwrap().success());
    let (r0, r1, signers) = (b.path("r0.json"), b.path("r1.json"), b.path("signers"));
    for args in [
        vec!["verify", &r1, "--allowed-signers", &signers, "--signer", WHO],
        vec!["diff", &r0, &r1, "--require-signed", "--allowed-signers", &signers, "--signer", WHO],
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_aegisq")).args(&args).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        let until = Instant::now() + Duration::from_secs(60);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break Some(status);
            }
            if Instant::now() > until {
                child.kill().unwrap();
                child.wait().unwrap();
                break None;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(status.expect("it waits for the pipe").code(), Some(2), "{}", args[0]);
    }
}

/// C2b-10: `attest r.json -o r.json` replaced the report.
#[cfg(unix)]
#[test]
fn attest_does_not_overwrite_what_it_is_about() {
    let b = Bench::new();
    b.scan("r.json", T0, MD5, &[]);
    std::fs::write(b.at("p.toml"), "x = 1\n").unwrap();
    std::os::unix::fs::symlink(b.at("r.json"), b.at("link.json")).unwrap();
    std::fs::hard_link(b.at("r.json"), b.at("hard.json")).unwrap();
    let same = |n: &str| Path::new(&b.path("app")).join("..").join(n).to_str().unwrap().to_string();
    let before = (b.sha256("r.json"), b.sha256("p.toml"));
    for target in [b.path("r.json"), b.path("link.json"), b.path("hard.json"), same("r.json"), b.path("p.toml")] {
        let out = aegisq(&["attest", &b.path("r.json"), "--policy", &b.path("p.toml"), "-o", &target]);
        assert_eq!(out.status.code(), Some(2), "{target}: {}", stderr(&out));
        assert_eq!((b.sha256("r.json"), b.sha256("p.toml")), before, "{target}");
    }
    let out = aegisq(&["attest", &b.path("r.json"), "-o", &b.path("s.json")]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
}

/// CB-1, CB-9: whatever a report has beside the fields that are read, `diff`
/// and `verify` check it as what it is read as. `runs` made a native report
/// SARIF for the check alone, and `BomFormat` took a CBOM out of it.
#[test]
fn no_member_switches_the_check_of_a_signed_report_off() {
    let b = Bench::new();
    b.scan("r0.json", T0, CLEAN, &[]);
    b.scan("r0.cbom.json", T0, CLEAN, &[]);
    let verify = |name: &str| aegisq(&["verify", &b.path(name), "--allowed-signers", &b.path("signers"), "--signer", WHO]);
    let hidden = "\"Coverage\": {\"complete\": false}";
    for member in ["\"runs\": []", "\"runs\": 1", "\"runs\": null", "\"Runs\": []", "\"version\": \"2.1.0\", \"runs\": []", "\"x\": {}"] {
        for (name, before, start) in [
            ("r1.json", "r0.json", format!("{{{member}, {hidden},")),
            ("r1.cbom.json", "r0.cbom.json", format!("{{{member}, \"Components\": [],")),
            ("r1.json", "r0.json", format!("{{{member}, \"BomFormat\": \"CycloneDX\", \"Components\": [],")),
            ("r1.cbom.json", "r0.cbom.json", format!("{{{member}, \"BomFormat\": \"x\",")),
        ] {
            b.scan(name, T0 + DAY, CLEAN, &[]);
            let text = std::fs::read_to_string(b.at(name)).unwrap();
            let start = if name == "r1.json" && member.contains("version") { start.replace("\"version\"", "\"Version\"") } else { start };
            std::fs::write(b.at(name), text.replacen('{', &start, 1)).unwrap();
            b.sign(name);
            assert_eq!(b.diff(before, name, &[]).status.code(), Some(2), "diff: {name} {start}");
            assert_eq!(verify(name).status.code(), Some(1), "verify: {name} {start}");
        }
    }
    // Members that change nothing are no reason to refuse.
    b.scan("r1.json", T0 + DAY, CLEAN, &[]);
    let text = std::fs::read_to_string(b.at("r1.json")).unwrap();
    std::fs::write(b.at("r1.json"), text.replacen('{', "{\"runs\": [],", 1)).unwrap();
    b.sign("r1.json");
    assert_eq!(b.diff("r0.json", "r1.json", &[]).status.code(), Some(0));
    assert_eq!(verify("r1.json").status.code(), Some(0));
}

/// CB-2: a file that starts as JSON and cannot be read here as such was
/// verified as if it were a table. JSON Lines have a document on each line.
#[test]
fn a_signed_file_that_is_nearly_json_is_not_verified_unread() {
    let b = Bench::new();
    let report = "{\"tool\": \"aegisq\", \"Tool\": \"x\", \"findings\": []";
    let utf16 = |s: &str| [0xff, 0xfe].into_iter().chain(s.encode_utf16().flat_map(u16::to_le_bytes)).collect::<Vec<u8>>();
    let refused: Vec<(&str, Vec<u8>)> = vec![
        ("byte-order mark", format!("\u{feff}{report}}}").into_bytes()),
        ("number", format!("{report}, \"n\": 1e999}}").into_bytes()),
        ("NaN", format!("{report}, \"n\": NaN}}").into_bytes()),
        ("surrogate", format!("{report}, \"n\": \"\\ud800\"}}").into_bytes()),
        ("two documents", format!("{report}}} {{}}").into_bytes()),
        ("UTF-16", utf16(&format!("{report}}}"))),
        ("Latin-1", [report.as_bytes(), b", \"n\": \"\xe9\"}"].concat()),
        ("white space", format!("\u{a0}\u{3000}\u{85}\n{report}}}").into_bytes()),
        ("comment", format!("{report} /* */}}").into_bytes()),
        ("array", b"[{\"a\": 1, \"a\": 2}, 1e999]".to_vec()),
        ("second line", b"{\"a\": 1}\n{\"b\": 1, \"b\": 2}\n".to_vec()),
        ("last line", b"{\"a\": 1}\n{\"b\": 1\n".to_vec()),
    ];
    let accepted: Vec<(&str, Vec<u8>)> = vec![
        ("JSON Lines", b"{\"a\": 1}\n\n{\"a\": 2}\r\n".to_vec()),
        ("Markdown", b"# Report\n\n{x}\n".to_vec()),
        ("link", b"[report](x)\n".to_vec()),
        ("table", "Größe  1\n".as_bytes().to_vec()),
        ("empty", Vec::new()),
        ("Latin-1 text", b"Gr\xf6\xdfe\n".to_vec()),
    ];
    for (code, files) in [(1, refused), (0, accepted)] {
        for (what, bytes) in files {
            std::fs::write(b.at("f"), bytes).unwrap();
            b.sign("f");
            let out = aegisq(&["verify", &b.path("f"), "--allowed-signers", &b.path("signers"), "--signer", WHO]);
            assert_eq!(out.status.code(), Some(code), "{what}: {}{}", stdout(&out), stderr(&out));
        }
    }
}
