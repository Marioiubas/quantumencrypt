//! SLH-DSA (FIPS 205) known-answer tests on the embedded ACVP subset.
//!
//! The subset holds every fast ('f') parameter set and one small ('s') case
//! per hash family (SHA2 and SHAKE) for each of keyGen, sigGen and sigVer.
//! RustCrypto `slh-dsa` must pass every case its API can run, and report the
//! rest (HashSLH-DSA, the pre-hash variant) as skipped with a reason;
//! aws-lc-rs 1.19 has no SLH-DSA, so every row is skipped.

use aegisq_bench::kat::{run, CaseResult, KatReport, Verdict};
use aegisq_bench::provider::SlhParam;
use aegisq_bench::providers;
use std::collections::BTreeSet;
use std::sync::OnceLock;

const SETS: [&str; 3] = ["SLH-DSA keyGen", "SLH-DSA sigGen", "SLH-DSA sigVer"];

/// The embedded SLH-DSA vector sets only.
fn slh_sets() -> Vec<(String, aegisq_bench::acvp::VectorSet)> {
    aegisq_bench::embedded().into_iter().filter(|(_, s)| s.algorithm == "SLH-DSA").collect()
}

/// One run of the SLH-DSA subset against every built-in provider, shared by
/// the tests below (signing with the 's' parameter sets is slow in debug).
fn report() -> &'static KatReport {
    static R: OnceLock<KatReport> = OnceLock::new();
    R.get_or_init(|| run(&slh_sets(), &providers::all()))
}

fn rows<'a>(provider: &'a str) -> impl Iterator<Item = &'static CaseResult> + 'a {
    report().results.iter().filter(move |r| r.provider == provider)
}

#[test]
fn the_embedded_vectors_hold_the_three_slh_dsa_sets() {
    let mut labels: Vec<String> = slh_sets().iter().map(|(_, s)| s.label()).collect();
    labels.sort();
    assert_eq!(labels, SETS);
    for (_, set) in slh_sets() {
        assert_eq!(set.revision, "FIPS205");
        for g in &set.groups {
            assert!(SlhParam::parse(&g.parameter_set).is_some(), "{}: unknown parameter set {}", set.label(), g.parameter_set);
        }
    }
}

#[test]
fn subset_covers_every_fast_parameter_set_and_one_small_one_per_hash_family() {
    for (_, set) in slh_sets() {
        let params: BTreeSet<&str> = set.groups.iter().map(|g| g.parameter_set.as_str()).collect();
        let fast: BTreeSet<&str> = SlhParam::ALL.iter().map(|p| p.name()).filter(|n| n.ends_with('f')).collect();
        assert!(fast.is_subset(&params), "{}: missing fast sets {:?}", set.label(), fast.difference(&params).collect::<Vec<_>>());
        for family in ["SHA2", "SHAKE"] {
            let small: Vec<_> = set
                .groups
                .iter()
                .filter(|g| g.parameter_set.starts_with(&format!("SLH-DSA-{family}-")) && g.parameter_set.ends_with('s'))
                .collect();
            assert_eq!(small.iter().map(|g| g.tests.len()).sum::<usize>(), 1, "{}: one 's' case for {family}", set.label());
        }
    }
}

#[test]
fn rustcrypto_passes_every_case_it_can_run() {
    let fails: Vec<_> = rows("rustcrypto").filter(|r| matches!(r.verdict, Verdict::Fail(_))).collect();
    assert!(fails.is_empty(), "{fails:#?}");
    // Every parameter set passes keyGen, sigGen and sigVer.
    for set in SETS {
        for p in SlhParam::ALL {
            let passed = rows("rustcrypto").any(|r| r.vector_set == set && r.parameter_set == p.name() && r.verdict == Verdict::Pass);
            let present = rows("rustcrypto").any(|r| r.vector_set == set && r.parameter_set == p.name());
            assert_eq!(passed, present, "{set} {}: present but nothing passed", p.name());
        }
        let all_params = rows("rustcrypto").filter(|r| r.vector_set == set && r.verdict == Verdict::Pass).map(|r| r.parameter_set.clone());
        assert_eq!(all_params.collect::<BTreeSet<_>>().len(), 8, "{set}: six 'f' sets and two 's' sets");
    }
}

#[test]
fn rustcrypto_runs_deterministic_hedged_external_and_internal_signing() {
    let passing: BTreeSet<&str> = rows("rustcrypto").filter(|r| r.verdict == Verdict::Pass).map(|r| r.operation.as_str()).collect();
    for op in [
        "keyGen",
        "sigGen external deterministic",
        "sigGen external hedged",
        "sigGen internal deterministic",
        "sigGen internal hedged",
        "sigVer external",
        "sigVer internal",
    ] {
        assert!(passing.contains(op), "no passing '{op}' case: {passing:?}");
    }
    // sigVer runs both outcomes: a valid signature accepted, an invalid one rejected.
    let sigver = slh_sets().into_iter().find(|(_, s)| s.mode == "sigVer").unwrap().1;
    let outcomes: BTreeSet<bool> = sigver.groups.iter().flat_map(|g| &g.tests).filter_map(|t| t["testPassed"].as_bool()).collect();
    assert_eq!(outcomes, BTreeSet::from([false, true]));
}

#[test]
fn rustcrypto_skips_hash_slh_dsa_with_a_reason() {
    let pre_hash: Vec<_> = rows("rustcrypto").filter(|r| r.operation.contains("pre-hash")).collect();
    assert!(!pre_hash.is_empty(), "the subset has HashSLH-DSA cases");
    for r in pre_hash {
        match &r.verdict {
            Verdict::Skip(why) => assert!(why.contains("HashSLH-DSA"), "{why}"),
            other => panic!("{} tc {}: {other:?}", r.vector_set, r.tc_id),
        }
    }
    // Nothing else is skipped.
    let other_skips: Vec<_> =
        rows("rustcrypto").filter(|r| !r.operation.contains("pre-hash") && matches!(r.verdict, Verdict::Skip(_))).collect();
    assert!(other_skips.is_empty(), "{other_skips:#?}");
}

#[test]
fn aws_lc_rs_rows_are_skipped_as_not_exposed() {
    let mut n = 0;
    for r in rows("aws-lc-rs") {
        assert_eq!(r.verdict, Verdict::Skip("not exposed by aws-lc-rs 1.19".into()), "{} tc {}", r.vector_set, r.tc_id);
        n += 1;
    }
    let cases: usize = slh_sets().iter().map(|(_, s)| s.cases()).sum();
    assert!(n > 0);
    assert_eq!(n, cases);
}

#[test]
fn the_text_report_names_slh_dsa_rows_and_skip_reasons() {
    let text = aegisq_bench::text::render(report());
    for needle in
        ["SLH-DSA keyGen", "SLH-DSA sigGen", "SLH-DSA sigVer", "SLH-DSA-SHAKE-256f", "not exposed by aws-lc-rs 1.19", "HashSLH-DSA"]
    {
        assert!(text.contains(needle), "missing {needle:?} in\n{text}");
    }
}

/// `slh-dsa` panics on a seed or randomizer of the wrong length; the
/// provider must turn those into rejections, and bad keys or signatures into
/// a failed verification.
#[test]
fn rustcrypto_rejects_wrong_lengths_without_panicking() {
    use aegisq_bench::provider::{Answer, SlhInterface, SlhSignInput, SlhVerifyInput};
    let rc = providers::by_name("rustcrypto").unwrap();
    let p = SlhParam::Shake128f; // n = 16
    for (a, b, c) in [(15, 16, 16), (16, 17, 16), (16, 16, 0)] {
        let r = rc.slh_dsa_keygen(p, &vec![0; a], &vec![0; b], &vec![0; c]);
        assert!(matches!(r, Answer::Rejected(_)), "{a}/{b}/{c}: {r:?}");
    }
    let Answer::Value((pk, sk)) = rc.slh_dsa_keygen(p, &[1; 16], &[2; 16], &[3; 16]) else { panic!("keygen") };
    let sign = |sk: &[u8], addrnd: Option<&[u8]>| {
        rc.slh_dsa_sign(p, &SlhSignInput { sk, interface: SlhInterface::Internal, message: b"m", context: b"", addrnd, pre_hash: None })
    };
    assert!(matches!(sign(&sk, Some(&[0; 15])), Answer::Rejected(_)));
    assert!(matches!(sign(&sk[1..], None), Answer::Rejected(_)));
    let long_ctx = [0u8; 256];
    let r = rc.slh_dsa_sign(
        p,
        &SlhSignInput { sk: &sk, interface: SlhInterface::External, message: b"m", context: &long_ctx, addrnd: None, pre_hash: None },
    );
    assert!(matches!(r, Answer::Rejected(_)), "{r:?}");
    let Answer::Value(sig) = sign(&sk, None) else { panic!("sign") };
    let verify = |pk: &[u8], signature: &[u8]| {
        rc.slh_dsa_verify(
            p,
            &SlhVerifyInput { pk, interface: SlhInterface::Internal, message: b"m", context: b"", signature, pre_hash: None },
        )
    };
    assert_eq!(verify(&pk, &sig), Answer::Value(true));
    assert_eq!(verify(&pk[1..], &sig), Answer::Value(false));
    assert_eq!(verify(&pk, &sig[1..]), Answer::Value(false));
}
