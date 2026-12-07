//! Runs ACVP vector sets against providers.

use crate::acvp::{Case, Group, VectorSet};
use crate::hex;
use crate::provider::{Answer, DsaInterface, DsaParam, KemParam, Provider, SignInput, VerifyInput};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "verdict", content = "detail", rename_all = "lowercase")]
pub enum Verdict {
    Pass,
    Fail(String),
    Skip(String),
}

#[derive(Debug, Clone, Serialize)]
pub struct CaseResult {
    pub provider: String,
    /// e.g. `ML-KEM encapDecap`.
    pub vector_set: String,
    /// e.g. `decapsulation`, `sigVer external pure`.
    pub operation: String,
    pub parameter_set: String,
    pub tg_id: u64,
    pub tc_id: u64,
    #[serde(flatten)]
    pub verdict: Verdict,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Tally {
    pub pass: usize,
    pub fail: usize,
    pub skip: usize,
    /// Distinct skip reasons.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skip_reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct KatReport {
    pub providers: Vec<ProviderInfo>,
    pub vector_sets: Vec<SetInfo>,
    pub results: Vec<CaseResult>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProviderInfo {
    pub name: String,
    pub about: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SetInfo {
    pub name: String,
    pub source: String,
    pub cases: usize,
}

/// Case counts over a whole report.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Totals {
    pub pass: usize,
    pub fail: usize,
    pub skip: usize,
}

impl KatReport {
    pub fn totals(&self) -> Totals {
        Totals {
            pass: self.count(|v| *v == Verdict::Pass),
            fail: self.count(|v| matches!(v, Verdict::Fail(_))),
            skip: self.count(|v| matches!(v, Verdict::Skip(_))),
        }
    }

    /// The machine-readable report: providers, vector sets, totals and
    /// every case result. `schema_version` is the major version shared with
    /// AegisQ's other native JSON formats (`aegisq_report::SCHEMA_VERSION`).
    pub fn to_json(&self) -> String {
        let doc = serde_json::json!({
            "format": "aegisq-bench-kat/1",
            "schema_version": "1",
            "providers": self.providers,
            "vector_sets": self.vector_sets,
            "totals": self.totals(),
            "results": self.results,
        });
        serde_json::to_string_pretty(&doc).expect("report serialises") + "\n"
    }

    pub fn failures(&self) -> impl Iterator<Item = &CaseResult> {
        self.results.iter().filter(|r| matches!(r.verdict, Verdict::Fail(_)))
    }

    pub fn count(&self, f: impl Fn(&Verdict) -> bool) -> usize {
        self.results.iter().filter(|r| f(&r.verdict)).count()
    }

    /// Tallies per (provider, vector set, operation, parameter set).
    pub fn summary(&self) -> BTreeMap<(String, String, String, String), Tally> {
        let mut m: BTreeMap<_, Tally> = BTreeMap::new();
        for r in &self.results {
            let t = m.entry((r.provider.clone(), r.vector_set.clone(), r.operation.clone(), r.parameter_set.clone())).or_default();
            match &r.verdict {
                Verdict::Pass => t.pass += 1,
                Verdict::Fail(_) => t.fail += 1,
                Verdict::Skip(why) => {
                    t.skip += 1;
                    if !t.skip_reasons.contains(why) {
                        t.skip_reasons.push(why.clone());
                    }
                }
            }
        }
        m
    }
}

/// Compare bytes; on mismatch say where they first differ.
fn same(what: &str, expected: &[u8], got: &[u8]) -> Result<(), String> {
    if expected == got {
        return Ok(());
    }
    let at = expected.iter().zip(got).position(|(a, b)| a != b).unwrap_or(expected.len().min(got.len()));
    let window = |b: &[u8]| hex::encode(&b[at.min(b.len())..(at + 8).min(b.len())]);
    Err(format!(
        "{what} differs at byte {at} (expected {} bytes, got {}): expected …{}…, got …{}…",
        expected.len(),
        got.len(),
        window(expected),
        window(got)
    ))
}

fn judge<T>(a: Answer<T>, check: impl FnOnce(T) -> Result<(), String>) -> Verdict {
    match a {
        Answer::Value(v) => match check(v) {
            Ok(()) => Verdict::Pass,
            Err(e) => Verdict::Fail(e),
        },
        Answer::Rejected(e) => Verdict::Fail(format!("provider rejected a valid input: {e}")),
        Answer::Unsupported(why) => Verdict::Skip(why.to_string()),
    }
}

fn expect_flag(expected: bool, got: bool, what: &str) -> Result<(), String> {
    if expected == got {
        Ok(())
    } else if expected {
        Err(format!("rejected a valid {what}"))
    } else {
        Err(format!("accepted an invalid {what}"))
    }
}

/// Run one test case; returns the operation label and the verdict.
fn run_case(set: &VectorSet, g: &Group, c: &Case<'_>, p: &dyn Provider) -> Result<(String, Verdict), String> {
    match (set.algorithm.as_str(), set.mode.as_str()) {
        ("ML-KEM", "keyGen") => {
            let param = KemParam::parse(&g.parameter_set).ok_or("unknown ML-KEM parameter set")?;
            let (d, z, ek, dk) = (c.hex("d")?, c.hex("z")?, c.hex("ek")?, c.hex("dk")?);
            Ok(("keyGen".into(), judge(p.ml_kem_keygen(param, &d, &z), |(e, k)| same("ek", &ek, &e).and_then(|()| same("dk", &dk, &k)))))
        }
        ("ML-KEM", "encapDecap") => {
            let param = KemParam::parse(&g.parameter_set).ok_or("unknown ML-KEM parameter set")?;
            let function = g.function.as_deref().unwrap_or("");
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
                other => Verdict::Skip(format!("ML-KEM function '{other}' is not supported by the harness")),
            };
            Ok((function.to_string(), v))
        }
        ("ML-DSA", "keyGen") => {
            let param = DsaParam::parse(&g.parameter_set).ok_or("unknown ML-DSA parameter set")?;
            let (seed, pk, sk) = (c.hex("seed")?, c.hex("pk")?, c.hex("sk")?);
            Ok(("keyGen".into(), judge(p.ml_dsa_keygen(param, &seed), |(a, b)| same("pk", &pk, &a).and_then(|()| same("sk", &sk, &b)))))
        }
        ("ML-DSA", mode @ ("sigGen" | "sigVer")) => {
            let param = DsaParam::parse(&g.parameter_set).ok_or("unknown ML-DSA parameter set")?;
            let interface = match (g.signature_interface.as_deref(), g.external_mu) {
                (_, Some(true)) => DsaInterface::ExternalMu,
                (Some("internal"), _) => DsaInterface::Internal,
                _ => DsaInterface::External,
            };
            let pre_hash = if g.pre_hash.as_deref() == Some("preHash") { c.text("hashAlg") } else { None };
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
                let deterministic = g.deterministic.unwrap_or(false);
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
        _ => Ok((set.mode.clone(), Verdict::Skip(format!("{} is not supported by the harness", set.label())))),
    }
}

/// Run every case of every set against every provider.
pub fn run(sets: &[(String, VectorSet)], providers: &[&dyn Provider]) -> KatReport {
    let mut results = Vec::new();
    for p in providers {
        for (_, set) in sets {
            for g in &set.groups {
                for t in &g.tests {
                    let c = Case(t);
                    let (operation, verdict) = match run_case(set, g, &c, *p) {
                        Ok(x) => x,
                        Err(e) => (set.mode.clone(), Verdict::Fail(format!("malformed test case: {e}"))),
                    };
                    results.push(CaseResult {
                        provider: p.name().into(),
                        vector_set: set.label(),
                        operation,
                        parameter_set: g.parameter_set.clone(),
                        tg_id: g.tg_id,
                        tc_id: c.tc_id(),
                        verdict,
                    });
                }
            }
        }
    }
    KatReport {
        providers: providers.iter().map(|p| ProviderInfo { name: p.name().into(), about: p.about().into() }).collect(),
        vector_sets: sets.iter().map(|(src, s)| SetInfo { name: s.label(), source: src.clone(), cases: s.cases() }).collect(),
        results,
    }
}
