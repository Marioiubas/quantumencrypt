//! The example regulatory timeline packs in examples/policies/
//! (docs/PLAN_1.0.md, 05-04-timeline-packs).
//!
//! Every pack must load with `aegisq policy check` against a fresh scan of
//! examples/simulated-bank, carry a source URL, a retrieved date, a quoted
//! sentence and an empty `verified_by` on every entry, and be labelled
//! UNREVIEWED in every output until a person has verified it. The packs are
//! examples: nothing in AegisQ loads them by default.
//!
//! The bank is scanned with `--exclude 'secrets/**'` so that the exit codes
//! show the packs' deadlines; the private-key fixture would make every check
//! of the whole bank exit 1 (05-02-policy).

use aegisq_policy::rules::{Action, RuleSet};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;

const PACKS: [&str; 3] =
    ["examples/policies/cnsa-2.0.toml", "examples/policies/eu-pqc-roadmap.toml", "examples/policies/nist-ir-8547.toml"];
const NIST: &str = "examples/policies/nist-ir-8547.toml";
const CNSA: &str = "examples/policies/cnsa-2.0.toml";
const EU: &str = "examples/policies/eu-pqc-roadmap.toml";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn aegisq(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aegisq")).args(args).current_dir(repo()).env_remove("SOURCE_DATE_EPOCH").output().expect("run aegisq")
}

fn expect(args: &[&str], want: i32) -> Output {
    let out = aegisq(args);
    assert_eq!(
        out.status.code(),
        Some(want),
        "aegisq {args:?}\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

/// The simulated bank's report without its private-key fixture.
fn bank() -> &'static str {
    static BANK: OnceLock<(tempfile::TempDir, String)> = OnceLock::new();
    &BANK
        .get_or_init(|| {
            // Held by a static, so never dropped: keep it under the target directory.
            let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
            let path = dir.path().join("bank.json").to_str().unwrap().to_string();
            expect(
                &["scan", "examples/simulated-bank", "--reproducible", "--exclude", "secrets/**", "--format", "json", "--output", &path],
                0,
            );
            (dir, path)
        })
        .1
}

fn check(pack: &str, as_of: &str, extra: &[&str], want: i32) -> Value {
    let mut args = vec!["policy", "check", "--policy", pack, bank(), "--as-of", as_of, "--format", "json"];
    args.extend_from_slice(extra);
    let out = expect(&args, want);
    serde_json::from_slice(&out.stdout).expect("policy check JSON")
}

/// (rule id, state) of every entry, for rules of the pack (not the built-in).
fn states(doc: &Value) -> Vec<(String, String)> {
    doc["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| (e["rule_id"].as_str().unwrap().to_string(), e["state"].as_str().unwrap().to_string()))
        .collect()
}

fn has(doc: &Value, rule: &str, state: &str) -> bool {
    states(doc).iter().any(|(r, s)| r == rule && s == state)
}

fn load(pack: &str) -> RuleSet {
    RuleSet::from_bytes(&std::fs::read(repo().join(pack)).unwrap()).unwrap_or_else(|e| panic!("{pack}: {e}"))
}

// ---------------------------------------------------------------------------
// Acceptance

#[test]
fn every_pack_loads_with_policy_check_against_the_simulated_bank() {
    for pack in PACKS {
        // Before any deadline in the packs: everything is pending, nothing fails.
        let doc = check(pack, "2026-12-07", &[], 0);
        assert_eq!(doc["policy"]["path"], pack);
        assert!(doc["policy"]["rules"].as_array().unwrap().len() >= 3, "{pack}");
        assert_eq!(doc["summary"]["violations"], 0, "{pack}: {:#?}", states(&doc));
        assert!(doc["summary"]["pending"].as_u64().unwrap() > 0, "{pack} matches nothing in the bank");
        // Every format loads it and says it is unreviewed.
        for format in ["text", "markdown", "sarif"] {
            let out = expect(&["policy", "check", "--policy", pack, bank(), "--as-of", "2026-12-07", "--format", format], 0);
            assert!(String::from_utf8_lossy(&out.stdout).contains("UNREVIEWED"), "{pack} {format}");
        }
    }
}

#[test]
fn every_entry_has_a_source_a_quote_a_retrieved_date_and_no_verifier_yet() {
    for pack in PACKS {
        let rules = load(pack);
        assert!(rules.name().unwrap().contains("UNREVIEWED"), "{pack}");
        assert!(rules.description().unwrap().contains("mapping, not legal advice; verify against source"), "{pack}");
        for rule in rules.rules() {
            let id = &rule.id;
            assert_eq!(rule.action, Action::Deny, "{pack} {id}: example packs only set deadlines");
            assert!(rule.after.is_some(), "{pack} {id}: every entry is dated");
            assert!(rule.source.as_deref().is_some_and(|s| s.starts_with("https://")), "{pack} {id}: source");
            assert!(rule.retrieved.is_some(), "{pack} {id}: retrieved");
            assert!(rule.quote.as_deref().is_some_and(|q| !q.trim().is_empty()), "{pack} {id}: quote");
            // Filled in by a person, never by a tool or an agent.
            assert_eq!(rule.verified_by.as_deref(), Some(""), "{pack} {id}: verified_by");
        }
    }
}

#[test]
fn packs_are_never_loaded_by_default() {
    // `--policy` is required: there is no built-in or default rule file.
    let out = expect(&["policy", "check", bank()], 2);
    assert!(String::from_utf8_lossy(&out.stderr).contains("--policy"));
    // No source file refers to the packs.
    let mut stack = vec![repo().join("crates")];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                if path.file_name().is_some_and(|n| n != "tests" && n != "target") {
                    stack.push(path);
                }
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                assert!(!text.contains("examples/policies"), "{} refers to the example packs", path.display());
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The deadlines, as mapped, on the bank

#[test]
fn nist_ir_8547_deprecates_after_2030_and_disallows_after_2035() {
    let doc = check(NIST, "2030-12-31", &[], 0);
    assert!(has(&doc, "nist-ir8547-key-establishment-deprecated", "pending"));
    let doc = check(NIST, "2031-01-01", &[], 1);
    for rule in ["nist-ir8547-key-establishment-deprecated", "nist-ir8547-signatures-deprecated", "nist-ir8547-other-deprecated"] {
        assert!(has(&doc, rule, "violation"), "{rule}: {:#?}", states(&doc));
    }
    assert!(has(&doc, "nist-ir8547-key-establishment-disallowed", "pending"));
    // Deprecation is a medium-severity finding in the pack: --fail-on high
    // passes until disallowance.
    check(NIST, "2031-01-01", &["--fail-on", "high", "--policy-sha256", &sha256(NIST)], 0);
    let doc = check(NIST, "2035-12-31", &["--fail-on", "high"], 0);
    assert!(has(&doc, "nist-ir8547-signatures-disallowed", "pending"));
    let doc = check(NIST, "2036-01-01", &["--fail-on", "high"], 1);
    for rule in ["nist-ir8547-key-establishment-disallowed", "nist-ir8547-signatures-disallowed"] {
        assert!(has(&doc, rule, "violation"), "{rule}");
    }
}

#[test]
fn cnsa_2_0_key_establishment_after_2030_and_everything_after_2031() {
    let doc = check(CNSA, "2031-01-01", &[], 1);
    assert!(has(&doc, "cnsa2-quantum-vulnerable-key-establishment", "violation"));
    assert!(has(&doc, "cnsa2-quantum-vulnerable", "pending"));
    let doc = check(CNSA, "2032-01-01", &[], 1);
    for rule in ["cnsa2-quantum-vulnerable", "cnsa2-aes-256-only", "cnsa2-ml-kem-1024-only"] {
        assert!(has(&doc, rule, "violation"), "{rule}: {:#?}", states(&doc));
    }
    // ML-KEM-768 and the X25519MLKEM768 hybrid are not CNSA 2.0 parameters,
    // nor is AES-128; AES-256 is.
    let mlkem = algorithms(&doc, "cnsa2-ml-kem-1024-only");
    assert!(mlkem.iter().any(|a| a == "ML-KEM-768") && mlkem.iter().any(|a| a == "X25519MLKEM768"), "{mlkem:?}");
    let aes = algorithms(&doc, "cnsa2-aes-256-only");
    assert!(!aes.is_empty() && aes.iter().all(|a| a.starts_with("AES-128")), "{aes:?}");
}

#[test]
fn eu_roadmap_medium_risk_after_2035_and_high_risk_only_in_named_scopes() {
    let doc = check(EU, "2035-12-31", &[], 0);
    assert!(has(&doc, "eu-roadmap-medium-risk", "pending"));
    let doc = check(EU, "2036-01-01", &[], 1);
    assert!(has(&doc, "eu-roadmap-medium-risk", "violation"));
    // The bank names no scope "High-risk ...", so the high-risk rule matches
    // nothing until an organisation names its high-risk scopes.
    assert!(!states(&doc).iter().any(|(r, _)| r == "eu-roadmap-high-risk"));
    let doc = check(EU, "2031-01-01", &[], 0);
    assert_eq!(doc["summary"]["violations"], 0);

    // Edited to name the bank's archive (30-year retention) as high risk, the
    // rule fires there after the end of 2030.
    let dir = tempfile::tempdir().unwrap();
    let edited = dir.path().join("eu.toml");
    let text = std::fs::read_to_string(repo().join(EU)).unwrap();
    assert!(text.contains("scope = \"High-risk*\""));
    std::fs::write(&edited, text.replace("scope = \"High-risk*\"", "scope = \"Archive*\"")).unwrap();
    let edited = edited.to_str().unwrap();
    let doc = check(edited, "2030-12-31", &[], 0);
    assert!(has(&doc, "eu-roadmap-high-risk", "pending"));
    let doc = check(edited, "2031-01-01", &[], 1);
    let hits: Vec<&Value> = doc["entries"].as_array().unwrap().iter().filter(|e| e["rule_id"] == "eu-roadmap-high-risk").collect();
    assert!(!hits.is_empty());
    assert!(hits.iter().all(|e| e["state"] == "violation" && e["finding"]["scope"] == "Archive protection"), "{hits:#?}");
}

/// The algorithms of the findings a rule matched.
fn algorithms(doc: &Value, rule: &str) -> Vec<String> {
    doc["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["rule_id"] == rule)
        .filter_map(|e| e["finding"]["algorithm"].as_str().map(str::to_string))
        .collect()
}

fn sha256(pack: &str) -> String {
    aegisq_policy::rules::sha256_hex(&std::fs::read(repo().join(pack)).unwrap())
}
