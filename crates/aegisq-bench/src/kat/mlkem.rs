//! ML-KEM (FIPS 203) test cases: keyGen and encapDecap.

use super::{expect_flag, judge, not_supported, same, Verdict};
use crate::acvp::{Case, Group, VectorSet};
use crate::provider::{Answer, KemParam, Provider};

/// Run one ML-KEM test case; returns the operation label and the verdict.
pub(super) fn run_case(set: &VectorSet, g: &Group, c: &Case<'_>, p: &dyn Provider) -> Result<(String, Verdict), String> {
    match set.mode.as_str() {
        "keyGen" => {
            let param = KemParam::parse(&g.parameter_set).ok_or("unknown ML-KEM parameter set")?;
            let (d, z, ek, dk) = (c.hex("d")?, c.hex("z")?, c.hex("ek")?, c.hex("dk")?);
            match p.ml_kem_keygen(param, &d, &z) {
                // A provider that keeps decapsulation keys in seed form can
                // still show its ek. The operation label says that dk was not
                // compared, so such a pass is never read as a full keyGen pass.
                Answer::Unsupported(why) => match p.ml_kem_keygen_ek(param, &d, &z) {
                    Answer::Unsupported(_) => Ok(("keyGen".into(), Verdict::Skip(why.into_owned()))),
                    partial => Ok(("keyGen (ek only)".into(), judge(partial, |e| same("ek", &ek, &e)))),
                },
                full => Ok(("keyGen".into(), judge(full, |(e, k)| same("ek", &ek, &e).and_then(|()| same("dk", &dk, &k))))),
            }
        }
        "encapDecap" => {
            let param = KemParam::parse(&g.parameter_set).ok_or("unknown ML-KEM parameter set")?;
            let function = g.function.as_deref().ok_or("the group does not say which function it tests")?;
            let v = match function {
                "encapsulation" => {
                    let (ek, m, c_exp, k_exp) = (c.hex("ek")?, c.hex("m")?, c.hex("c")?, c.hex("k")?);
                    judge(p.ml_kem_encaps(param, &ek, &m), |(ct, k)| same("c", &c_exp, &ct).and_then(|()| same("k", &k_exp, &k)))
                }
                // Expected K covers implicit rejection: for a modified ciphertext
                // it is the rejection value J(z || c), so it is compared either way.
                "decapsulation" => {
                    let (dk, ct, k_exp) = (c.hex("dk")?, c.hex("c")?, c.hex("k")?);
                    judge(p.ml_kem_decaps(param, &dk, &ct), |k| same("k", &k_exp, &k))
                }
                "encapsulationKeyCheck" => {
                    let (ek, ok) = (c.hex("ek")?, c.flag("testPassed")?);
                    judge(p.ml_kem_accepts_ek(param, &ek), |got| expect_flag(ok, got, "encapsulation key"))
                }
                "decapsulationKeyCheck" => {
                    let (dk, ok) = (c.hex("dk")?, c.flag("testPassed")?);
                    judge(p.ml_kem_accepts_dk(param, &dk), |got| expect_flag(ok, got, "decapsulation key"))
                }
                // Refused when the set is loaded; a set built in memory fails.
                other => return Err(format!("ML-KEM function '{other}' is not one the harness can run")),
            };
            Ok((function.to_string(), v))
        }
        _ => Ok(not_supported(set)),
    }
}
