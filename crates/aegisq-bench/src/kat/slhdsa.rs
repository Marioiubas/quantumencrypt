//! SLH-DSA (FIPS 205) test cases: keyGen, sigGen and sigVer.
//!
//! ACVP sigGen groups are deterministic (opt_rand = PK.seed) or hedged (the
//! case supplies `additionalRandomness`), and either use the external
//! interface (message and context; `preHash` selects HashSLH-DSA) or the
//! internal one (the formatted message M'). SLH-DSA has no external-μ
//! interface.

use super::{expect_flag, judge, not_supported, same, Verdict};
use crate::acvp::{Case, Group, VectorSet};
use crate::provider::{Provider, SlhInterface, SlhParam, SlhSignInput, SlhVerifyInput};

/// Run one SLH-DSA test case; returns the operation label and the verdict.
pub(super) fn run_case(set: &VectorSet, g: &Group, c: &Case<'_>, p: &dyn Provider) -> Result<(String, Verdict), String> {
    match set.mode.as_str() {
        "keyGen" => {
            let param = SlhParam::parse(&g.parameter_set).ok_or("unknown SLH-DSA parameter set")?;
            let (sk_seed, sk_prf, pk_seed) = (c.hex("skSeed")?, c.hex("skPrf")?, c.hex("pkSeed")?);
            let (pk, sk) = (c.hex("pk")?, c.hex("sk")?);
            let answer = p.slh_dsa_keygen(param, &sk_seed, &sk_prf, &pk_seed);
            Ok(("keyGen".into(), judge(answer, |(a, b)| same("pk", &pk, &a).and_then(|()| same("sk", &sk, &b)))))
        }
        mode @ ("sigGen" | "sigVer") => {
            let param = SlhParam::parse(&g.parameter_set).ok_or("unknown SLH-DSA parameter set")?;
            // As the group says; never a default (AQ-15).
            let interface = match g.signature_interface.as_deref() {
                Some("internal") => SlhInterface::Internal,
                Some("external") => SlhInterface::External,
                _ => return Err("the group does not say which interface it tests".into()),
            };
            let pre_hash = if g.pre_hash.as_deref() == Some("preHash") {
                Some(c.text("hashAlg").ok_or("pre-hash test case has no 'hashAlg'")?)
            } else {
                None
            };
            let message = c.hex("message")?;
            let context = c.hex_or_empty("context")?;
            let mut op = format!(
                "{mode} {}",
                match interface {
                    SlhInterface::External => "external",
                    SlhInterface::Internal => "internal",
                }
            );
            if pre_hash.is_some() {
                op.push_str(" pre-hash");
            }
            if mode == "sigGen" {
                let deterministic = g.deterministic.ok_or("sigGen test group has no 'deterministic'")?;
                op.push_str(if deterministic { " deterministic" } else { " hedged" });
                let addrnd = if deterministic { None } else { Some(c.hex("additionalRandomness")?) };
                let (sk, sig) = (c.hex("sk")?, c.hex("signature")?);
                let input = SlhSignInput { sk: &sk, interface, message: &message, context: &context, addrnd: addrnd.as_deref(), pre_hash };
                Ok((op, judge(p.slh_dsa_sign(param, &input), |s| same("signature", &sig, &s))))
            } else {
                let (pk, sig, ok) = (c.hex("pk")?, c.hex("signature")?, c.flag("testPassed")?);
                let input = SlhVerifyInput { pk: &pk, interface, message: &message, context: &context, signature: &sig, pre_hash };
                Ok((op, judge(p.slh_dsa_verify(param, &input), |got| expect_flag(ok, got, "signature"))))
            }
        }
        _ => Ok(not_supported(set)),
    }
}
