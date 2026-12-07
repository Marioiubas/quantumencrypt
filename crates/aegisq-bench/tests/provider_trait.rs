//! The SLH-DSA (FIPS 205) part of the `Provider` trait: parameter sets, and
//! the rule that a provider which does not offer an operation says so with a
//! reason instead of passing or failing it.

use aegisq_bench::provider::{Answer, Provider, SlhInterface, SlhParam, SlhSignInput, SlhVerifyInput};
use aegisq_bench::providers;

/// The twelve FIPS 205 parameter sets, as ACVP names them.
const SLH_DSA: [&str; 12] = [
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHA2-192s",
    "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-256s",
    "SLH-DSA-SHA2-256f",
    "SLH-DSA-SHAKE-128s",
    "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHAKE-192s",
    "SLH-DSA-SHAKE-192f",
    "SLH-DSA-SHAKE-256s",
    "SLH-DSA-SHAKE-256f",
];

#[test]
fn every_fips_205_parameter_set_parses_and_round_trips() {
    for name in SLH_DSA {
        let p = SlhParam::parse(name).unwrap_or_else(|| panic!("{name} does not parse"));
        assert_eq!(p.name(), name);
    }
    let all: Vec<&str> = SlhParam::ALL.iter().map(|p| p.name()).collect();
    assert_eq!(all, SLH_DSA);
}

#[test]
fn near_miss_parameter_set_names_are_rejected() {
    for name in ["", "SLH-DSA-SHA2-128", "SLH-DSA-SHA2-128S", "slh-dsa-sha2-128s", "SLH-DSA-SHA3-128s", "SPHINCS+-SHA2-128s", "ML-DSA-44"] {
        assert_eq!(SlhParam::parse(name), None, "{name:?} parsed");
    }
}

fn sign_input<'a>() -> SlhSignInput<'a> {
    SlhSignInput { sk: &[0; 64], interface: SlhInterface::External, message: b"m", context: b"", addrnd: None, pre_hash: None }
}

fn verify_input<'a>() -> SlhVerifyInput<'a> {
    SlhVerifyInput { pk: &[0; 32], interface: SlhInterface::External, message: b"m", context: b"", signature: &[0; 8], pre_hash: None }
}

/// An answer with its value (which a provider without SLH-DSA never
/// produces) dropped.
fn unit<T>(a: Answer<T>) -> Answer<()> {
    match a {
        Answer::Value(_) => Answer::Value(()),
        Answer::Rejected(e) => Answer::Rejected(e),
        Answer::Unsupported(why) => Answer::Unsupported(why),
        Answer::Failed(e) => Answer::Failed(e),
    }
}

/// The answers a provider gives for SLH-DSA keyGen, sigGen and sigVer.
fn slh_answers(p: &dyn Provider, param: SlhParam) -> [Answer<()>; 3] {
    [
        unit(p.slh_dsa_keygen(param, &[0; 16], &[0; 16], &[0; 16])),
        unit(p.slh_dsa_sign(param, &sign_input())),
        unit(p.slh_dsa_verify(param, &verify_input())),
    ]
}

#[test]
fn aws_lc_rs_reports_slh_dsa_as_not_exposed() {
    let aws = providers::by_name("aws-lc-rs").expect("aws-lc-rs provider");
    for param in SlhParam::ALL {
        for answer in slh_answers(aws, param) {
            assert_eq!(answer, Answer::Unsupported("not exposed by aws-lc-rs 1.19".into()), "{}", param.name());
        }
    }
}

/// A provider that implements nothing but its name.
struct Bare;

impl Provider for Bare {
    fn name(&self) -> &'static str {
        "bare"
    }
    fn about(&self) -> &'static str {
        "test provider with no operations"
    }
}

#[test]
fn slh_dsa_defaults_to_unsupported_with_a_reason() {
    for param in SlhParam::ALL {
        for answer in slh_answers(&Bare, param) {
            match answer {
                Answer::Unsupported(why) => assert!(!why.trim().is_empty(), "empty skip reason"),
                other => panic!("{}: default answered {other:?}", param.name()),
            }
        }
    }
}
