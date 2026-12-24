//! ML-DSA (FIPS 204) test cases: keyGen, sigGen and sigVer.

use super::{expect_flag, judge, not_supported, same, Verdict};
use crate::acvp::{Case, Group, VectorSet};
use crate::provider::{DsaInterface, DsaParam, Provider, SignInput, VerifyInput};

/// Run one ML-DSA test case; returns the operation label and the verdict.
pub(super) fn run_case(set: &VectorSet, g: &Group, c: &Case<'_>, p: &dyn Provider) -> Result<(String, Verdict), String> {
    match set.mode.as_str() {
        "keyGen" => {
            let param = DsaParam::parse(&g.parameter_set).ok_or("unknown ML-DSA parameter set")?;
            let (seed, pk, sk) = (c.hex("seed")?, c.hex("pk")?, c.hex("sk")?);
            Ok(("keyGen".into(), judge(p.ml_dsa_keygen(param, &seed), |(a, b)| same("pk", &pk, &a).and_then(|()| same("sk", &sk, &b)))))
        }
        mode @ ("sigGen" | "sigVer") => {
            let param = DsaParam::parse(&g.parameter_set).ok_or("unknown ML-DSA parameter set")?;
            // As the group says; never a default (AQ-15).
            let interface = match (g.signature_interface.as_deref(), g.external_mu) {
                (Some("internal"), Some(true)) => DsaInterface::ExternalMu,
                (Some("internal"), Some(false)) => DsaInterface::Internal,
                (Some("external"), Some(false)) => DsaInterface::External,
                _ => return Err("the group does not say which interface it tests".into()),
            };
            let pre_hash = if g.pre_hash.as_deref() == Some("preHash") {
                Some(c.text("hashAlg").ok_or("pre-hash test case has no 'hashAlg'")?)
            } else {
                None
            };
            let message = if interface == DsaInterface::ExternalMu { c.hex("mu")? } else { c.hex("message")? };
            let context = c.hex_or_empty("context")?;
            let mut op = format!(
                "{mode} {}",
                match interface {
                    DsaInterface::External => "external",
                    DsaInterface::Internal => "internal",
                    DsaInterface::ExternalMu => "external-mu",
                }
            );
            if pre_hash.is_some() {
                op.push_str(" pre-hash");
            }
            if mode == "sigGen" {
                let deterministic = g.deterministic.ok_or("the group does not say whether signing is deterministic")?;
                op.push_str(if deterministic { " deterministic" } else { " hedged" });
                let rnd = if deterministic { None } else { Some(c.hex("rnd")?) };
                let (sk, sig) = (c.hex("sk")?, c.hex("signature")?);
                let input = SignInput { sk: &sk, interface, message: &message, context: &context, rnd: rnd.as_deref(), pre_hash };
                Ok((op, judge(p.ml_dsa_sign(param, &input), |s| same("signature", &sig, &s))))
            } else {
                let (pk, sig, ok) = (c.hex("pk")?, c.hex("signature")?, c.flag("testPassed")?);
                let input = VerifyInput { pk: &pk, interface, message: &message, context: &context, signature: &sig, pre_hash };
                Ok((op, judge(p.ml_dsa_verify(param, &input), |got| expect_flag(ok, got, "signature"))))
            }
        }
        _ => Ok(not_supported(set)),
    }
}
