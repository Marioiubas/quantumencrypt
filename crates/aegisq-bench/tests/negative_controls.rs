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
