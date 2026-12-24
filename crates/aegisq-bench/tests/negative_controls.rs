//! Negative controls: the harness must notice a wrong answer.
//!
//! Every case has one expected output altered (a hex value with its last
//! digit changed, or `testPassed` inverted). Every case that passed before
//! must now fail, for every provider. Without this, a comparison that was
//! accidentally skipped would look like a pass.

use aegisq_bench::acvp::VectorSet;
use aegisq_bench::kat::{run, Verdict};
use serde_json::Value;
use std::collections::BTreeSet;

/// The expected output to alter for a test group. Where a test has two
/// outputs, the one compared second, so both comparisons are exercised.
fn field(set: &VectorSet, function: Option<&str>) -> &'static str {
    match (set.algorithm.as_str(), set.mode.as_str(), function) {
        ("ML-KEM", "keyGen", _) => "dk",
        ("ML-KEM", "encapDecap", Some("encapsulation" | "decapsulation")) => "k",
        ("ML-DSA", "keyGen", _) => "sk",
        ("ML-DSA", "sigGen", _) => "signature",
        ("SLH-DSA", "keyGen", _) => "sk",
        ("SLH-DSA", "sigGen", _) => "signature",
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
fn altered_expected_values_fail_for_every_provider() {
    let sets = aegisq_bench::embedded();
    let providers = aegisq_bench::providers::all();
    let key = |r: &aegisq_bench::kat::CaseResult| (r.provider.clone(), r.vector_set.clone(), r.tc_id);

    let mut altered = sets.clone();
    let mut touched = BTreeSet::new();
    for (_, set) in &mut altered {
        let snapshot = set.clone();
        for g in &mut set.groups {
            let f = field(&snapshot, g.function.as_deref());
            for t in &mut g.tests {
                tamper(t.get_mut(f).unwrap_or_else(|| panic!("{} tg {}: no {f}", snapshot.label(), g.tg_id)));
                touched.insert((snapshot.label(), t["tcId"].as_u64().unwrap()));
            }
        }
    }

    let before = run(&sets, &providers);
    let passed: BTreeSet<_> = before
        .results
        .iter()
        .filter(|r| r.verdict == Verdict::Pass && touched.contains(&(r.vector_set.clone(), r.tc_id)))
        .map(key)
        .collect();
    assert_eq!(passed.len(), before.count(|v| *v == Verdict::Pass));
    assert!(passed.len() >= 100, "too few altered cases ran to be a useful control: {}", passed.len());

    let after = run(&altered, &providers);
    for r in &after.results {
        if passed.contains(&key(r)) {
            assert!(matches!(r.verdict, Verdict::Fail(_)), "{} {} tc {} still {:?}", r.provider, r.vector_set, r.tc_id, r.verdict);
        }
    }
    // Every set and operation with a passing case is covered by the control.
    let ops = |rep: &aegisq_bench::kat::KatReport, v: fn(&Verdict) -> bool| -> BTreeSet<_> {
        rep.results.iter().filter(|r| v(&r.verdict)).map(|r| (r.provider.clone(), r.vector_set.clone(), r.operation.clone())).collect()
    };
    let failing_ops = ops(&after, |v| matches!(v, Verdict::Fail(_)));
    for op in ops(&before, |v| *v == Verdict::Pass) {
        assert!(failing_ops.contains(&op), "no altered case fails for {op:?}");
    }
    // The control covers SLH-DSA keyGen, sigGen and sigVer (RustCrypto).
    for set in ["SLH-DSA keyGen", "SLH-DSA sigGen", "SLH-DSA sigVer"] {
        let n = passed.iter().filter(|(p, s, _)| p == "rustcrypto" && s == set).count();
        assert!(n > 0, "no passing {set} case to alter");
    }
}

/// Every hex value shortened by one byte: each case must come back as a
/// result, never a panic, from every provider. Only cases whose expected
/// outcome is rejection (`testPassed: false`) may still pass: a shortened
/// invalid key or signature is still invalid.
#[test]
fn malformed_values_are_failures_not_crashes() {
    let mut sets = aegisq_bench::embedded();
    let mut expect_reject = BTreeSet::new();
    for (_, set) in &mut sets {
        let label = set.label();
        for g in &mut set.groups {
            for t in &mut g.tests {
                if t.get("testPassed") == Some(&Value::Bool(false)) {
                    expect_reject.insert((label.clone(), t["tcId"].as_u64().unwrap()));
                }
                for (k, v) in t.iter_mut() {
                    if let Value::String(s) = v {
                        if k != "hashAlg" && s.len() >= 2 && s.chars().all(|c| c.is_ascii_hexdigit()) {
                            s.truncate(s.len() - 2);
                        }
                    }
                }
            }
        }
    }
    let r = run(&sets, &aegisq_bench::providers::all());
    let passed: Vec<_> = r
        .results
        .iter()
        .filter(|c| c.verdict == Verdict::Pass && !expect_reject.contains(&(c.vector_set.clone(), c.tc_id)))
        .map(|c| (&c.provider, &c.vector_set, &c.operation, c.tc_id))
        .collect();
    assert!(passed.is_empty(), "passed with shortened values: {passed:?}");
    let t = r.totals();
    assert!(t.fail >= 90, "{t:?}");
}

/// Every hex value keeps its length and gets one byte set to 0xff, at
/// several places. A signing key with a value out of range used to end the
/// whole run with a panic and no report (review of 2026-12-23, EXT-F4).
#[test]
fn corrupted_values_of_the_right_length_are_results_not_panics() {
    let clean = aegisq_bench::embedded();
    let providers = aegisq_bench::providers::all();
    for (num, den) in [(0, 1), (1, 25), (1, 10), (1, 3), (2, 3), (1, 1)] {
        let mut sets = clean.clone();
        // SLH-DSA signs with any bytes and is slow; one place is enough.
        sets.retain(|(_, s)| s.algorithm != "SLH-DSA" || num == 0);
        for (_, set) in &mut sets {
            for g in &mut set.groups {
                for t in &mut g.tests {
                    for (k, v) in t.iter_mut() {
                        if let Value::String(s) = v {
                            if k != "hashAlg" && s.len() >= 2 && s.chars().all(|c| c.is_ascii_hexdigit()) {
                                let at = (s.len() / 2 - 1) * num / den * 2;
                                s.replace_range(at..at + 2, "FF");
                            }
                        }
                    }
                }
            }
        }
        let r = run(&sets, &providers);
        assert_eq!(r.results.len(), sets.iter().map(|(_, s)| s.cases()).sum::<usize>() * providers.len());
        let panicked: Vec<_> = r.failures().filter(|f| format!("{:?}", f.verdict).contains("panicked")).collect();
        assert!(panicked.is_empty(), "{num}/{den}: {panicked:?}");
    }
}

/// The range check for ML-DSA signing keys: each packed value of s1 and s2
/// is at most 2*eta. It takes every key the provider makes, and refuses the
/// first and the last coefficient when they are one too large.
#[test]
fn an_ml_dsa_signing_key_with_a_value_out_of_range_is_refused() {
    use aegisq_bench::provider::{Answer, DsaInterface, DsaParam, Provider, SignInput};
    let p = aegisq_bench::providers::rustcrypto::RustCrypto;
    // Bits per value, the largest value allowed, bytes of s1 and s2.
    for (param, bits, max, len) in
        [(DsaParam::MlDsa44, 3, 4u8, 8 * 96), (DsaParam::MlDsa65, 4, 8, 11 * 128), (DsaParam::MlDsa87, 3, 4, 15 * 96)]
    {
        let sign = |sk: &[u8]| {
            let i = SignInput { sk, interface: DsaInterface::External, message: b"m", context: b"", rnd: None, pre_hash: None };
            p.ml_dsa_sign(param, &i)
        };
        let Answer::Value((_, sk)) = p.ml_dsa_keygen(param, &[7; 32]) else { panic!("keygen") };
        assert!(matches!(sign(&sk), Answer::Value(_)), "{param:?}");
        // The first value is in the low bits of the first byte, the last one
        // in the high bits of the last byte.
        let (first, last) = (128, 128 + len - 1);
        let set = |at: usize, shift: u32, value: u8| {
            let mut k = sk.clone();
            k[at] = k[at] & !(((1u8 << bits) - 1) << shift) | value << shift;
            sign(&k)
        };
        for (at, shift) in [(first, 0), (last, 8 - bits)] {
            assert!(!matches!(set(at, shift, max), Answer::Rejected(_) | Answer::Failed(_)), "{param:?} at {at}: the largest value");
            assert!(matches!(set(at, shift, max + 1), Answer::Rejected(_)), "{param:?} at {at}: one more");
        }
    }
}

/// A provider that panics fails that case, and the report is still written.
#[test]
fn a_panic_in_a_provider_is_a_failed_case() {
    struct Panics;
    impl aegisq_bench::provider::Provider for Panics {
        fn name(&self) -> &str {
            "panics"
        }
        fn about(&self) -> &str {
            "test"
        }
        fn ml_kem_keygen(
            &self,
            _: aegisq_bench::provider::KemParam,
            _: &[u8],
            _: &[u8],
        ) -> aegisq_bench::provider::Answer<(Vec<u8>, Vec<u8>)> {
            panic!("a test panic, expected in the output")
        }
    }
    let sets: Vec<_> = aegisq_bench::embedded().into_iter().filter(|(_, s)| s.label() == "ML-KEM keyGen").collect();
    let r = run(&sets, &[&Panics]);
    assert_eq!((r.totals().fail, r.totals().pass, r.totals().skip), (sets[0].1.cases(), 0, 0));
}
