//! Fuzz entry points (not part of the library API).
//!
//! Each function takes arbitrary bytes, runs one parser of untrusted input
//! and checks the invariants that must hold for every input; a violation
//! panics, which libFuzzer reports as a crash. The cargo-fuzz targets in
//! `fuzz/` call these, and `crates/aegisq-cli/tests/fuzz_corpus.rs` replays
//! the committed corpora through them on stable Rust.

use crate::rules::{self, RuleSet, State, PRIVATE_KEY_RULE_ID};
use crate::{assess_all, AssessedFinding, Policy};
use aegisq_core::algorithm as alg;
use aegisq_core::{AssetKind, Finding, KeyMaterialKind, Location, Usage};
use std::sync::LazyLock;
use time::macros::date;
use time::Date;

fn at(path: &str, line: usize) -> Location {
    Location { path: path.into(), line: Some(line) }
}

/// A small inventory with one finding of each kind a rule can match, plus a
/// private key that is marked suppressed, as a hand-edited report could
/// mark it.
fn findings() -> Vec<Finding> {
    let mut private = Finding::new(
        AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, format: "PKCS#1 RSA".into() },
        Some(alg::rsa(Some(2048))),
        Usage::Unknown,
        at("secrets/hsm.pem", 1),
        "pem.private-key",
    );
    private.suppressed = Some("waive me".into());
    let mut suppressed = Finding::new(AssetKind::Algorithm, Some(alg::md5()), Usage::Integrity, at("src/cache.py", 3), "python.hashlib");
    suppressed.suppressed = Some("cache key".into());
    vec![
        private,
        Finding::new(
            AssetKind::Algorithm,
            Some(alg::rsa(Some(2048))),
            Usage::KeyEstablishment,
            at("archive/wrap.py", 7),
            "python.cryptography",
        ),
        Finding::new(
            AssetKind::Algorithm,
            Some(alg::ecdsa(Some("P-256"))),
            Usage::Authentication,
            at("payments/Sign.java", 12),
            "java.jca",
        ),
        Finding::new(AssetKind::Algorithm, Some(alg::ml_kem(768)), Usage::KeyEstablishment, at("pq/kem.go", 4), "go.mlkem"),
        Finding::new(
            AssetKind::Algorithm,
            Some(alg::aes(Some(128), Some("GCM"))),
            Usage::DataEncryption,
            at("archive/blob.py", 9),
            "python.cryptography",
        ),
        suppressed,
    ]
}

static ASSESSED: LazyLock<Vec<AssessedFinding>> = LazyLock::new(|| assess_all(findings(), &Policy::default()));

/// Dates before, between and after typical deadlines.
const DATES: [Date; 4] = [date!(2020 - 01 - 01), date!(2027 - 06 - 30), date!(2027 - 07 - 01), date!(2040 - 01 - 01)];

fn is_private_key(f: &AssessedFinding) -> bool {
    matches!(f.finding.asset, AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, .. })
}

/// `RuleSet::from_bytes`: a `policy check` rule file. A rule set that loads
/// is evaluated on a fixed inventory on several dates: a private key is
/// always a violation of the built-in rule, and no rule waives or
/// suppresses it.
pub fn fuzz_rules(data: &[u8]) {
    let Ok(rules) = RuleSet::from_bytes(data) else { return };
    assert_eq!(rules.sha256(), rules::sha256_hex(data));
    for as_of in DATES {
        let eval = rules::evaluate(&rules, &ASSESSED, as_of);
        for f in ASSESSED.iter().filter(|f| is_private_key(f)) {
            let mine: Vec<_> = eval.entries.iter().filter(|e| e.finding.fingerprint == f.fingerprint).collect();
            assert!(
                mine.iter().any(|e| e.rule_id == PRIVATE_KEY_RULE_ID && e.state == State::Violation),
                "a private key is not a violation on {as_of}"
            );
            assert!(
                mine.iter().all(|e| matches!(e.state, State::Violation | State::Pending)),
                "a rule waived or suppressed a private key on {as_of}"
            );
        }
        assert!(eval.violations_at_or_above(None) >= 1);
        let report = rules::ReportInfo { subject: "fuzz".into(), generated: "2026-01-01T00:00:00Z".into(), version: "0".into() };
        let _ = rules::PolicyCheck::new(&rules, None, report, eval, None).to_json();
    }
}

/// `Policy::from_toml`: an `aegisq.toml`. A policy that loads assesses the
/// fixed inventory with every exposure a probability in [0, 1] over a finite
/// horizon.
pub fn fuzz_config(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let Ok(policy) = Policy::from_toml(text) else { return };
    for f in assess_all(findings(), &policy) {
        if let Some(e) = &f.assessment.exposure {
            assert!((0.0..=1.0).contains(&e.probability), "exposure probability {}", e.probability);
            assert!(e.horizon_years.is_finite() && e.horizon_years >= 0.0, "horizon {}", e.horizon_years);
        }
        assert!(f.assessment.score <= 100, "score {}", f.assessment.score);
        let _ = policy.inputs_for(&f.finding.location.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_points_accept_empty_and_arbitrary_input() {
        for data in [&b""[..], b"\xff", b"schema_version = 1\n", b"[mosca]\nmigration_years = 3\n"] {
            fuzz_rules(data);
            fuzz_config(data);
        }
    }

    #[test]
    fn the_inventory_has_a_private_key_and_a_waivable_finding() {
        assert_eq!(ASSESSED.iter().filter(|f| is_private_key(f)).count(), 1);
        assert!(ASSESSED.iter().any(|f| !is_private_key(f) && f.is_active()));
    }

    #[test]
    fn a_rule_file_that_denies_and_waives_everything_still_leaves_the_private_key_a_violation() {
        let data = br#"schema_version = 1
[[rule]]
id = "deny-rsa"
description = "RSA"
match = { family = ["rsa"] }
severity = "high"

[[rule]]
id = "waive-all"
description = "every path"
action = "waive"
paths = ["**"]
"#;
        let rules = RuleSet::from_bytes(data).expect("a valid rule file");
        let eval = rules::evaluate(&rules, &ASSESSED, DATES[3]);
        assert!(eval.entries.iter().any(|e| e.state == State::Waived), "the waiver applies to the other RSA finding");
        fuzz_rules(data);
    }
}
