//! Config file contracts (docs/STABILITY.md): every `aegisq.toml`, probe
//! allow-list and policy rule file kept under `tests/compat/<version>/`
//! must keep loading, and keep meaning what it meant, in every 1.x release.
//!
//! * `aegisq.toml` files (any `aegisq.toml` in a compat directory) load
//!   with the current parser, drive `scan --config` and `mosca --config`,
//!   and their scopes still reach the findings they name;
//! * allow-lists (`allow-list*.toml`) load into the same targets, pins and
//!   proxies (only in builds with the `probe` feature, which owns the
//!   parser; nothing is contacted);
//! * policy rule files (`policies/*.toml`) load and evaluate against the
//!   report of the same release with `policy check`.
//!
//! The fixtures are the files earlier releases shipped, byte for byte (see
//! each directory's README.md). Never edit them: when a later release must
//! read one differently, the test says what is expected, not the fixture.

use aegisq_policy::rules;
use aegisq_policy::Policy;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn aegisq(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aegisq")).args(args).current_dir(repo()).env_remove("SOURCE_DATE_EPOCH").output().expect("run aegisq")
}

fn code(out: &Output) -> i32 {
    out.status.code().expect("aegisq exited normally")
}

/// Every `tests/compat/<version>/` directory, oldest first.
fn compat_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> =
        std::fs::read_dir(repo().join("tests/compat")).unwrap().flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
    dirs.sort();
    let names: Vec<String> = dirs.iter().map(|d| d.file_name().unwrap().to_string_lossy().into_owned()).collect();
    for v in ["v0.4.0", "v0.8.0"] {
        assert!(names.iter().any(|n| n == v), "tests/compat/{v} is missing: {names:?}");
    }
    dirs
}

/// Files in `dir` (not below it) whose name satisfies `keep`, sorted.
fn files_in(dir: &Path, keep: impl Fn(&str) -> bool) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut out: Vec<PathBuf> =
        rd.flatten().map(|e| e.path()).filter(|p| p.is_file() && p.file_name().and_then(|n| n.to_str()).is_some_and(&keep)).collect();
    out.sort();
    out
}

fn aegisq_tomls() -> Vec<PathBuf> {
    compat_dirs().iter().flat_map(|d| files_in(d, |n| n == "aegisq.toml")).collect()
}

fn rule_files() -> Vec<PathBuf> {
    compat_dirs().iter().flat_map(|d| files_in(&d.join("policies"), |n| n.ends_with(".toml"))).collect()
}

fn rel(p: &Path) -> String {
    p.strip_prefix(repo()).unwrap_or(p).display().to_string()
}

// ---------------------------------------------------------------------------
// aegisq.toml

/// The scopes the simulated bank's aegisq.toml has declared since 0.4.0,
/// with the X, Y and S each one sets.
const BANK_SCOPES: &[(&str, f64, f64, f64)] = &[
    ("Payment authorisation", 7.0, 6.0, 10.0),
    ("Interbank communications", 10.0, 6.0, 0.0),
    ("Customer identity", 2.0, 4.0, 0.0),
    ("Archive protection", 30.0, 5.0, 0.0),
    ("Digital-asset custody", 10.0, 8.0, 0.0),
    ("Root of trust", 10.0, 8.0, 0.0),
];

#[test]
fn every_compat_aegisq_toml_loads_with_the_same_meaning() {
    let files = aegisq_tomls();
    assert!(files.len() >= 2, "expected the 0.4.0 and 0.8.0 aegisq.toml: {files:?}");
    for path in &files {
        let p = Policy::from_file(path).unwrap_or_else(|e| panic!("{}: {e}", rel(path)));
        assert_eq!(p.defaults.data_lifetime_years, 10.0, "{}", rel(path));
        assert_eq!(p.defaults.migration_years, 5.0, "{}", rel(path));
        assert_eq!((p.thresholds.high, p.thresholds.medium), (0.30, 0.10), "{}", rel(path));
        let scopes: Vec<(&str, f64, f64, f64)> = p
            .scopes
            .iter()
            .map(|s| (s.name.as_str(), s.inputs.data_lifetime_years, s.inputs.migration_years, s.inputs.signature_validity_years))
            .collect();
        assert_eq!(scopes, BANK_SCOPES, "{}", rel(path));
        assert_eq!(p.scope_for("services/payments/src/main/java/bank/payments/PaymentSigner.java").unwrap().name, "Payment authorisation");
    }
}

#[test]
fn every_compat_aegisq_toml_drives_scan_and_mosca() {
    for path in aegisq_tomls() {
        let config = rel(&path);
        let out = aegisq(&["mosca", "-x", "10", "-y", "5", "--config", &config]);
        assert_eq!(code(&out), 0, "mosca --config {config}: {}", String::from_utf8_lossy(&out.stderr));

        let out = aegisq(&["scan", "examples/simulated-bank", "--config", &config, "--format", "json"]);
        assert_eq!(code(&out), 0, "scan --config {config}: {}", String::from_utf8_lossy(&out.stderr));
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["policy_source"], config.as_str());
        let archive = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["location"]["path"] == "services/archive/archive.py" && f["algorithm"]["name"] == "RSA-3072")
            .expect("the archive's RSA key transport");
        assert_eq!(archive["assessment"]["scope"], "Archive protection", "{config}");
        assert_eq!(archive["assessment"]["priority"], "high", "{config}");
    }
}

#[test]
fn a_changed_aegisq_toml_is_refused() {
    // Negative control: the loader is strict, so the checks above are not
    // passing on a parser that accepts anything.
    let text = std::fs::read_to_string(&aegisq_tomls()[0]).unwrap();
    let misspelt = text.replace("[mosca]\n", "[mosca]\ndata_lifetime_yeras = 3\n");
    assert_ne!(misspelt, text);
    assert!(Policy::from_toml(&misspelt).is_err());
    let tmp = tempfile::tempdir().unwrap();
    let bad = tmp.path().join("aegisq.toml");
    std::fs::write(&bad, misspelt).unwrap();
    assert_eq!(code(&aegisq(&["scan", "examples/simulated-bank", "--config", bad.to_str().unwrap()])), 2);
}

// ---------------------------------------------------------------------------
// Probe allow-lists

#[cfg(feature = "probe")]
mod allow_lists {
    use super::*;
    use aegisq_probe::allow::{AllowList, Protocol};
    use std::net::IpAddr;

    fn allow_lists() -> Vec<PathBuf> {
        compat_dirs().iter().flat_map(|d| files_in(d, |n| n.starts_with("allow-list") && n.ends_with(".toml"))).collect()
    }

    fn load(path: &Path) -> AllowList {
        AllowList::from_file(path).unwrap_or_else(|e| panic!("{}: {e}", rel(path)))
    }

    #[test]
    fn every_compat_allow_list_loads() {
        let files = allow_lists();
        assert!(files.len() >= 3, "expected the 0.4.0 and 0.8.0 allow-lists: {files:?}");
        for path in &files {
            let list = load(path);
            assert!(!list.targets.is_empty(), "{}", rel(path));
            // Every target is selectable by its own name, and nothing else is.
            for t in &list.targets {
                assert_eq!(list.select(&[t.to_string()]).unwrap(), vec![t.clone()], "{}", rel(path));
            }
            assert!(list.select(&["tls://not-listed.example:443".into()]).is_err());
        }
    }

    #[test]
    fn the_example_allow_list_keeps_its_targets() {
        for dir in compat_dirs() {
            let path = dir.join("allow-list.toml");
            if !path.exists() {
                continue;
            }
            let list = load(&path);
            let names: Vec<String> = list.targets.iter().map(ToString::to_string).collect();
            assert_eq!(names, ["tls://online.bank.example:443", "ssh://10.20.0.5:22"], "{}", rel(&path));
            assert_eq!(list.targets[1].protocol, Protocol::Ssh);
            assert!(list.targets.iter().all(|t| t.address.is_none() && t.proxy.is_none()), "{}", rel(&path));
            assert!(list.proxies.is_empty());
        }
    }

    #[test]
    fn the_0_8_allow_list_keeps_its_pin_and_proxy() {
        let path = repo().join("tests/compat/v0.8.0/allow-list-v2.toml");
        let list = load(&path);
        assert_eq!(list.targets.len(), 1);
        let t = &list.targets[0];
        assert_eq!(t.to_string(), "tls://online.bank.example:443");
        assert_eq!(t.address, Some("203.0.113.10".parse::<IpAddr>().unwrap()));
        let proxy = t.proxy.as_ref().expect("the target goes through dmz");
        assert_eq!(proxy.name, "dmz");
        assert_eq!((proxy.host.as_str(), proxy.port), ("10.20.0.9", 1080));
        assert_eq!(proxy.address, Some("10.20.0.9".parse::<IpAddr>().unwrap()));
        assert_eq!(proxy.username_env.as_deref(), Some("AEGISQ_DMZ_USER"));
        assert_eq!(proxy.password_env.as_deref(), Some("AEGISQ_DMZ_PASS"));
        assert_eq!(list.proxies, vec![proxy.clone()]);
    }

    #[test]
    fn a_changed_allow_list_is_refused() {
        let text = std::fs::read_to_string(repo().join("tests/compat/v0.8.0/allow-list-v2.toml")).unwrap();
        let misspelt = text.replace("proxy = \"dmz\"", "proxi = \"dmz\"");
        assert_ne!(misspelt, text);
        assert!(AllowList::from_toml(&misspelt).is_err());
    }
}

// ---------------------------------------------------------------------------
// Policy rule files

#[test]
fn every_compat_rule_file_loads() {
    let files = rule_files();
    assert!(files.len() >= 4, "expected the 0.8.0 rule files: {files:?}");
    for path in &files {
        let set = rules::read_file(path, None).unwrap_or_else(|e| panic!("{}: {e}", rel(path)));
        assert!(!set.rules().is_empty(), "{}", rel(path));
        // The digest `policy check --policy-sha256` compares is of the bytes.
        assert_eq!(set.sha256(), rules::sha256_hex(&std::fs::read(path).unwrap()), "{}", rel(path));
    }
}

#[test]
fn every_compat_rule_file_evaluates_against_its_release_report() {
    let mut scoped = 0;
    for path in rule_files() {
        let dir = path.parent().unwrap().parent().unwrap();
        let report = rel(&dir.join("simulated-bank.json"));
        let digest = rules::sha256_hex(&std::fs::read(&path).unwrap());
        let file = rel(&path);
        // The reports of these releases do not say where their scopes come
        // from, and some files name a scope that the bank does not have.
        // With a pin that is an error since 1.1 (docs/POLICY.md, "Scopes and
        // the scanned tree"); without one it is a warning, as every other
        // rule file is evaluated in both ways.
        let by_scope = std::fs::read_to_string(&path).unwrap().lines().any(|l| l.starts_with("scope = "));
        scoped += usize::from(by_scope);
        for as_of in ["2026-01-01", "2036-01-01"] {
            for pin in [None, Some(digest.as_str())] {
                let mut args = vec!["policy", "check", "--policy", &file, &report, "--as-of", as_of, "--format", "json"];
                args.extend(pin.iter().flat_map(|p| ["--policy-sha256", p]));
                let out = aegisq(&args);
                let (c, err) = (code(&out), String::from_utf8_lossy(&out.stderr).into_owned());
                if by_scope && pin.is_some() {
                    assert!(c == 2 && err.contains("does not say where its scopes come from"), "{file} at {as_of}: exit {c}: {err}");
                    continue;
                }
                // 0 or 1 (the bank's private key is always a violation), never 2.
                assert!(c == 0 || c == 1, "policy check {file} at {as_of}: exit {c}: {err}");
                let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
                assert_eq!(doc["format"], "aegisq-policy-check");
                assert_eq!(doc["policy"]["sha256"], digest.as_str());
                assert_eq!(by_scope, err.contains("aegisq: warning: rule"), "{file}: {err}");
            }
        }
    }
    assert!(scoped >= 2, "{scoped}");
}

#[test]
fn a_changed_rule_file_is_refused() {
    let path = &rule_files()[0];
    let text = std::fs::read_to_string(path).unwrap();
    assert!(text.contains("[[rule]]"), "{}", rel(path));
    let misspelt = text.replacen("[[rule]]\n", "[[rule]]\nseverty = \"low\"\n", 1);
    assert!(rules::RuleSet::from_bytes(misspelt.as_bytes()).is_err());
}
