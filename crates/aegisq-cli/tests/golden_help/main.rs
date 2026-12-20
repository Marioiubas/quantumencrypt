//! Golden tests of the 1.0 interface freeze (docs/STABILITY.md).
//!
//! Each test compares what the current build produces with a file committed
//! next to this one, byte for byte:
//!
//! * `help/<command>.txt`: the full `--help` text of every subcommand,
//!   including the exit status the top-level help documents. Changing any
//!   help text, flag, default or possible value fails here; the flag set
//!   itself is also pinned item by item in `cli_contract.rs`.
//! * `schemas.sha256`: the SHA-256 of every published JSON Schema
//!   (`schemas/aegisq-*.schema.json`). The schema drift tests keep each
//!   schema equal to the Rust types; this pins the schemas themselves, so a
//!   regenerated schema is a visible interface change.
//! * `sarif.txt`: the SARIF rule IDs of `scan` and `policy check`, which
//!   finding status maps to which rule, and the `partialFingerprints` key.
//! * `fp1-simulated-bank.txt`: the fp1 fingerprint of every finding in
//!   `examples/simulated-bank`, with known answers of the fingerprint
//!   function itself below.
//!
//! The exit codes are pinned by `cli_contract.rs` (and documented in the
//! pinned top-level help); `aegisq generate` (hidden, outside the contract)
//! is checked at the end of this file.
//!
//! After an intended change, regenerate with
//!
//!   `AEGISQ_UPDATE_GOLDEN=1 cargo test -p aegisq-cli --test golden_help`
//!
//! and review the diff against docs/STABILITY.md: wording of help text may
//! change in a minor release; a removed or renamed flag, subcommand, exit
//! code, schema field, SARIF rule ID or fingerprint needs a major release.
//! The fp1 file only ever loses an entry when its finding is legitimately
//! gone; an entry whose fingerprint changes is a break of fp1.
//!
//! Help text depends on the build's features (probe, bench and the
//! experimental-* features add subcommands and flags). The plain files record
//! the default build; another build compares with `<command>@<features>.txt`
//! where it differs, and the update mode writes such a file only then.

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const UPDATE_VAR: &str = "AEGISQ_UPDATE_GOLDEN";

/// 2026-01-01T00:00:00Z, the clock of the other golden files.
const EPOCH: &str = "1767225600";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden_help")
}

fn updating() -> bool {
    std::env::var_os(UPDATE_VAR).is_some_and(|v| v == "1")
}

fn aegisq(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aegisq"))
        .args(args)
        .current_dir(repo())
        .env("SOURCE_DATE_EPOCH", EPOCH)
        .env_remove("NO_COLOR")
        .env_remove("CLICOLOR_FORCE")
        .output()
        .expect("run aegisq")
}

fn stdout_ok(args: &[&str]) -> String {
    let out = aegisq(args);
    assert_eq!(out.status.code(), Some(0), "aegisq {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).expect("UTF-8 output")
}

/// Compare `got` with the golden file `rel`, or rewrite it in update mode.
fn check(rel: &str, got: &str, what: &str) {
    let path = golden_dir().join(rel);
    if updating() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, got).unwrap();
        return;
    }
    let want = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e} (regenerate with {UPDATE_VAR}=1 and review the diff)", path.display()));
    if got != want {
        let first = got.lines().zip(want.lines()).position(|(g, w)| g != w).unwrap_or(got.lines().count().min(want.lines().count()));
        panic!(
            "{what} changed: {} differs from the current output, first at line {}.\n  golden:  {:?}\n  current: {:?}\n\
             If the change is intended, regenerate with {UPDATE_VAR}=1 cargo test -p aegisq-cli --test golden_help, review the \
             diff against docs/STABILITY.md (a removal or rename needs a major release) and commit it.",
            path.display(),
            first + 1,
            want.lines().nth(first).unwrap_or("<end of file>"),
            got.lines().nth(first).unwrap_or("<end of file>"),
        );
    }
}

// ---------------------------------------------------------------------------
// --help of every subcommand

/// The features this build has that change the help text, or "" for the
/// default build (ast, probe and bench; no experimental feature).
fn variant() -> String {
    let on: Vec<&str> = [
        ("ast", cfg!(feature = "ast")),
        ("probe", cfg!(feature = "probe")),
        ("bench", cfg!(feature = "bench")),
        ("experimental-signing", cfg!(feature = "experimental-signing")),
        ("experimental-ai", cfg!(feature = "experimental-ai")),
        ("experimental-data-policy", cfg!(feature = "experimental-data-policy")),
    ]
    .iter()
    .filter(|(_, on)| *on)
    .map(|(name, _)| *name)
    .collect();
    if on == ["ast", "probe", "bench"] {
        String::new()
    } else if on.is_empty() {
        "none".into()
    } else {
        on.join("+")
    }
}

/// The subcommands listed under "Commands:" in a help text (without `help`).
fn subcommands(help: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut inside = false;
    for line in help.lines() {
        if line.trim_end() == "Commands:" {
            inside = true;
            continue;
        }
        if inside {
            if !line.starts_with("  ") {
                break;
            }
            if !line.starts_with("   ") {
                let name = line.split_whitespace().next().unwrap();
                if name != "help" {
                    out.push(name.to_string());
                }
            }
        }
    }
    out
}

/// Every command path the help documents, from the top level down, with
/// its `--help` text.
fn all_help() -> Vec<(Vec<String>, String)> {
    let mut out = Vec::new();
    let mut queue: Vec<Vec<String>> = vec![vec![]];
    while let Some(path) = queue.pop() {
        let mut args: Vec<&str> = path.iter().map(String::as_str).collect();
        args.push("--help");
        let help = stdout_ok(&args);
        for sub in subcommands(&help).into_iter().rev() {
            let mut p = path.clone();
            p.push(sub);
            queue.push(p);
        }
        out.push((path, help));
    }
    out
}

fn help_file(path: &[String]) -> String {
    std::iter::once("aegisq").chain(path.iter().map(String::as_str)).collect::<Vec<_>>().join("-")
}

#[test]
fn subcommand_list_reader() {
    let help = "Usage: x <COMMAND>\n\nCommands:\n  scan   Scan a thing\n         that wraps\n  diff   Compare\n  help   Print this message\n\nOptions:\n  -h, --help  Print help\n";
    assert_eq!(subcommands(help), ["scan", "diff"]);
    assert!(subcommands("Usage: x\n\nOptions:\n  -h, --help  Print help\n").is_empty());
}

#[test]
fn help_of_every_subcommand_is_pinned() {
    let variant = variant();
    let helps = all_help();
    let mut names = BTreeSet::new();
    for (path, help) in &helps {
        let name = help_file(path);
        names.insert(name.clone());
        let what = format!("the --help text of `aegisq {}`", path.join(" "));
        if variant.is_empty() {
            check(&format!("help/{name}.txt"), help, &what);
            continue;
        }
        // Another feature set: its own file where the text differs from
        // the default build's, the default build's file otherwise.
        let own = format!("help/{name}@{variant}.txt");
        let plain = golden_dir().join(format!("help/{name}.txt"));
        if updating() {
            let same = std::fs::read_to_string(&plain).is_ok_and(|p| &p == help);
            if same {
                let _ = std::fs::remove_file(golden_dir().join(&own));
            } else {
                check(&own, help, &what);
            }
            continue;
        }
        if golden_dir().join(&own).exists() {
            check(&own, help, &what);
        } else {
            check(&format!("help/{name}.txt"), help, &what);
        }
    }
    assert!(names.contains("aegisq-scan") && names.contains("aegisq-policy-check"), "{names:?}");
    assert!(!names.iter().any(|n| n.starts_with("aegisq-generate")), "`aegisq generate` must stay hidden: {names:?}");

    // Every golden file of the default build belongs to a command: a stale
    // file means a subcommand disappeared. (Files of other feature sets,
    // `<command>@<features>.txt`, are checked by the builds that have them.)
    if variant.is_empty() && !updating() {
        for entry in std::fs::read_dir(golden_dir().join("help")).unwrap().flatten() {
            let file = entry.file_name().to_string_lossy().into_owned();
            let Some(command) = file.strip_suffix(".txt").filter(|n| !n.contains('@')) else { continue };
            assert!(names.contains(command), "help/{file} has no command in the default build: was `{command}` removed?");
        }
    }
}

#[test]
fn top_level_help_documents_the_exit_codes() {
    let help = stdout_ok(&["--help"]);
    for line in [
        "Exit status:",
        "  0  success: nothing tripped a gate",
        "  1  a gate tripped: --fail-on (a finding at or above it, or an incomplete scan unless --allow-incomplete), --fail-on-incomplete, --fail-on-new, a policy violation, a failed known-answer or size check",
        "  2  a usage, configuration or allow-list error, including a refused probe target",
    ] {
        assert!(help.lines().any(|l| l == line), "the top-level --help lacks {line:?}:\n{help}");
    }
}

// ---------------------------------------------------------------------------
// Published JSON Schemas

#[test]
fn published_schemas_are_pinned() {
    // The unified data-policy document is version 2 of the policy input
    // format (`schema_version = 2`), behind the non-default
    // experimental-data-policy feature and outside the stability contract
    // (docs/PLAN_2.0.md W1-04). Pinned here all the same, so a change shows.
    const EXPERIMENTAL_SCHEMAS: &[&str] = &["aegisq-policy.v2.schema.json"];
    let dir = repo().join("schemas");
    let mut files: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("aegisq-") && n.ends_with(".schema.json"))
        .collect();
    files.sort();
    assert!(files.len() >= 5, "expected the report, diff, bench, policy-check and policy-rules schemas: {files:?}");
    let mut got = String::new();
    for name in &files {
        let bytes = std::fs::read(dir.join(name)).unwrap();
        let doc: Value = serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("schemas/{name}: {e}"));
        assert!(name.contains(".v1.") || EXPERIMENTAL_SCHEMAS.contains(&name.as_str()), "schemas/{name}: every 1.x schema is version 1");
        assert_eq!(doc["$schema"], "https://json-schema.org/draft/2020-12/schema", "schemas/{name}");
        got.push_str(&format!("{}  schemas/{name}\n", hex(&Sha256::digest(&bytes))));
    }
    check("schemas.sha256", &got, "a published JSON Schema");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------------
// SARIF rule IDs and fp1 fingerprints

const BANK: &str = "examples/simulated-bank";
const BANK_POLICY: &str = "crates/aegisq-cli/tests/policy/archive-key-transport.toml";

struct BankScan {
    json: Value,
    sarif: Value,
    policy_sarif: Value,
}

fn bank_scan() -> BankScan {
    let tmp = tempfile::tempdir().unwrap();
    let json = tmp.path().join("bank.json");
    let sarif = tmp.path().join("bank.sarif");
    stdout_ok(&["scan", BANK, "--reproducible", "--json", json.to_str().unwrap(), "--sarif", sarif.to_str().unwrap()]);
    // Exit 1 is expected: the bank's private key is always a violation.
    let out = aegisq(&["policy", "check", "--policy", BANK_POLICY, json.to_str().unwrap(), "--as-of", "2027-07-01", "--format", "sarif"]);
    assert_eq!(out.status.code(), Some(1), "{}", String::from_utf8_lossy(&out.stderr));
    let read = |p: &Path| -> Value { serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap() };
    BankScan { json: read(&json), sarif: read(&sarif), policy_sarif: serde_json::from_slice(&out.stdout).unwrap() }
}

/// The `partialFingerprints` keys of every result, which must all be the
/// one pinned key, and the fingerprint under it.
fn result_fingerprints(sarif: &Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for r in sarif["runs"][0]["results"].as_array().unwrap() {
        let fps = r["partialFingerprints"].as_object().expect("every result has partialFingerprints");
        assert_eq!(fps.len(), 1, "{r}");
        let (key, fp) = fps.iter().next().unwrap();
        out.push((key.clone(), fp.as_str().unwrap().to_string()));
    }
    out
}

#[test]
fn sarif_rule_ids_are_pinned() {
    let scan = bank_scan();
    let mut got = String::from("# SARIF rule IDs (docs/STABILITY.md); regenerate with AEGISQ_UPDATE_GOLDEN=1\n\n");

    got.push_str("[scan rules: id name]\n");
    for r in scan.sarif["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap() {
        got.push_str(&format!("{} {}\n", r["id"].as_str().unwrap(), r["name"].as_str().unwrap()));
    }

    // Which rule each finding status maps to, as the bank's results show it.
    let status: BTreeMap<String, String> = scan.json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| (f["fingerprint"].as_str().unwrap().to_string(), f["assessment"]["status"].as_str().unwrap().to_string()))
        .collect();
    let mut by_status: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let results = scan.sarif["runs"][0]["results"].as_array().unwrap();
    assert!(!results.is_empty());
    for (r, (_, fp)) in results.iter().zip(result_fingerprints(&scan.sarif)) {
        let s = status.get(&fp).unwrap_or_else(|| panic!("SARIF result {fp} has no finding in the JSON report"));
        by_status.entry(s.clone()).or_default().insert(r["ruleId"].as_str().unwrap().to_string());
    }
    got.push_str("\n[scan results: finding status -> ruleId]\n");
    for (s, ids) in &by_status {
        assert_eq!(ids.len(), 1, "status {s} maps to several rules: {ids:?}");
        got.push_str(&format!("{s} {}\n", ids.iter().next().unwrap()));
    }
    let keys: BTreeSet<String> = result_fingerprints(&scan.sarif).into_iter().map(|(k, _)| k).collect();
    got.push_str("\n[scan partialFingerprints key]\n");
    for k in keys {
        got.push_str(&format!("{k}\n"));
    }

    got.push_str(&format!("\n[policy check rules for {BANK_POLICY}]\n"));
    for r in scan.policy_sarif["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap() {
        got.push_str(&format!("{}\n", r["id"].as_str().unwrap()));
    }
    let keys: BTreeSet<String> = result_fingerprints(&scan.policy_sarif).into_iter().map(|(k, _)| k).collect();
    assert!(!keys.is_empty(), "the policy check has results");
    got.push_str("\n[policy check partialFingerprints key]\n");
    for k in keys {
        got.push_str(&format!("{k}\n"));
    }
    check("sarif.txt", &got, "a SARIF rule ID or fingerprint key");
}

/// `fingerprint path detector`, one line per finding, sorted.
fn fp1_lines(report: &Value) -> BTreeSet<String> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            format!(
                "{} {} {}",
                f["fingerprint"].as_str().unwrap(),
                f["location"]["path"].as_str().unwrap(),
                f["detector"].as_str().unwrap()
            )
        })
        .collect()
}

#[test]
fn fp1_fingerprints_of_the_simulated_bank_are_pinned() {
    let current = fp1_lines(&bank_scan().json);
    let rel = "fp1-simulated-bank.txt";
    let header = "# fp1 fingerprints of examples/simulated-bank: fingerprint path detector (docs/STABILITY.md)\n";
    if updating() {
        let body: String = current.iter().map(|l| format!("{l}\n")).collect();
        check(rel, &format!("{header}{body}"), "");
        return;
    }
    let text = std::fs::read_to_string(golden_dir().join(rel)).unwrap();
    let pinned: BTreeSet<String> = text.lines().filter(|l| !l.starts_with('#') && !l.is_empty()).map(str::to_string).collect();
    assert!(pinned.len() >= 40, "the golden file lists too few findings ({})", pinned.len());
    // New findings are allowed (a detection change); a pinned finding whose
    // fingerprint is not produced any more is not.
    let missing: Vec<&String> = pinned.difference(&current).collect();
    assert!(
        missing.is_empty(),
        "{} pinned fp1 fingerprint(s) are no longer produced. If fp1 or the identity of a finding changed, that is a \
         breaking change (docs/STABILITY.md); if a finding is legitimately gone, regenerate with {UPDATE_VAR}=1.\n{missing:#?}",
        missing.len()
    );
}

/// Known answers of the fp1 function: 64-bit FNV-1a over the identity key,
/// `#` and the decimal occurrence index, as 16 lower-case hex digits. The
/// values were computed independently of the Rust code (with Python, from
/// the FNV-1a definition) and must never change within 1.x.
#[test]
fn fp1_known_answers() {
    use aegisq_core::finding::fingerprint;
    let cases = [
        ("", 0, "07c8fe07b4919c66"),
        ("a.py|py.md5|MD5|md5|integrity", 0, "947c56555dd0750e"),
        ("a.py|py.md5|MD5|md5|integrity", 1, "947c57555dd076c1"),
        ("a.py|py.md5|MD5|md5|integrity", 10, "1fbf570e693a1b83"),
        ("services/archive/archive.py|py.rsa.keygen|RSA-3072|rsa-3072|key-establishment", 0, "17cf4bce2ffbe06e"),
    ];
    for (key, occurrence, want) in cases {
        assert_eq!(fingerprint(key, occurrence), want, "fp1({key:?}, {occurrence})");
    }
}

// ---------------------------------------------------------------------------
// `aegisq generate` (hidden, outside the contract): completions and man pages

#[test]
fn completions_are_generated_for_every_supported_shell() {
    for shell in ["bash", "zsh", "fish", "powershell", "elvish"] {
        let script = stdout_ok(&["generate", "completions", shell]);
        assert!(script.len() > 1000, "{shell}: {} bytes", script.len());
        // fish writes long options without their dashes (`-l fail-on`).
        for word in ["scan", "diff", "policy", "fail-on", "reproducible", "include-unchanged"] {
            assert!(script.contains(word), "{shell} completions lack {word}");
        }
        // Hidden commands are not offered.
        assert!(!script.contains("generate"), "{shell} completions offer the hidden generate command");
    }
    // --output writes the same script to a file.
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("aegisq.bash");
    stdout_ok(&["generate", "completions", "bash", "--output", file.to_str().unwrap()]);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), stdout_ok(&["generate", "completions", "bash"]));
    // An unknown shell is a usage error.
    assert_eq!(aegisq(&["generate", "completions", "tcsh"]).status.code(), Some(2));
}

/// Request macros clap_mangen and the EXIT STATUS section use. A line
/// starting with `.` that is not one of these would not render as intended.
const ROFF_REQUESTS: &[&str] = &["TH", "SH", "SS", "PP", "TP", "IP", "RS", "RE", "B", "I", "br", "sp", "nf", "fi", "ie", "el", "\\\""];

#[test]
fn man_pages_render_for_every_command() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("man1");
    stdout_ok(&["generate", "man", "--out-dir", dir.to_str().unwrap()]);
    let mut pages: Vec<String> = std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    pages.sort();

    // One page per documented command, named after its path.
    let mut want: Vec<String> = all_help().into_iter().map(|(path, _)| format!("{}.1", help_file(&path))).collect();
    want.sort();
    assert_eq!(pages, want);

    for page in &pages {
        let text = std::fs::read_to_string(dir.join(page)).unwrap();
        let title = page.trim_end_matches(".1");
        // The title, after clap_mangen's preamble (a string definition for
        // the apostrophe).
        let th: Vec<&str> = text.lines().filter(|l| l.starts_with(".TH ")).collect();
        assert_eq!(th.len(), 1, "{page}");
        assert!(th[0].starts_with(&format!(".TH {title} 1 2026-01-01 \"aegisq ")), "{page}: {}", th[0]);
        assert!(th[0].ends_with(" \"AegisQ Manual\""), "{page}: {}", th[0]);
        for section in [".SH NAME", ".SH SYNOPSIS", ".SH DESCRIPTION", ".SH \"EXIT STATUS\""] {
            assert!(text.lines().any(|l| l == section), "{page} lacks {section}");
        }
        for line in text.lines().filter(|l| l.starts_with('.') || l.starts_with('\'')) {
            let request = line[1..].split_whitespace().next().unwrap_or("");
            assert!(ROFF_REQUESTS.contains(&request), "{page}: unexpected roff request {line:?}");
        }
    }
    let scan = std::fs::read_to_string(dir.join("aegisq-scan.1")).unwrap();
    assert!(scan.contains("fail\\-on"), "the scan page documents --fail-on");
    // The hidden command has no page.
    assert!(!pages.iter().any(|p| p.contains("generate")), "{pages:?}");
}
