//! Runs ACVP vector sets against providers.
//!
//! This module holds the report types, the comparison helpers and the loop
//! over sets, cases and providers; `mlkem`, `mldsa` and `slhdsa` turn one
//! test case of their algorithm into provider calls.

mod mldsa;
mod mlkem;
mod slhdsa;

use crate::acvp::{Case, Group, VectorSet};
use crate::hex;
use crate::provider::{Answer, Provider};
use schemars::JsonSchema;
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(tag = "verdict", content = "detail", rename_all = "lowercase")]
pub enum Verdict {
    Pass,
    Fail(String),
    Skip(String),
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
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

/// The JSON document of `aegisq bench kat --format json`, as written by
/// [`KatReport::to_json`] and described by `schemas/aegisq-bench.v1.schema.json`.
#[derive(Debug, Serialize, JsonSchema)]
pub struct KatDocument<'a> {
    #[schemars(extend("const" = "aegisq-bench-kat/1"))]
    pub format: &'static str,
    #[schemars(description = "Major version of the format: \"1\", shared with AegisQ's other native JSON formats.")]
    #[schemars(extend("const" = "1"))]
    pub schema_version: &'static str,
    pub providers: &'a [ProviderInfo],
    pub vector_sets: &'a [SetInfo],
    pub totals: Totals,
    pub results: &'a [CaseResult],
}

impl KatDocument<'_> {
    pub const FORMAT: &'static str = "aegisq-bench-kat/1";
}

#[derive(Debug, Clone, Serialize)]
pub struct KatReport {
    pub providers: Vec<ProviderInfo>,
    pub vector_sets: Vec<SetInfo>,
    pub results: Vec<CaseResult>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ProviderInfo {
    pub name: String,
    pub about: String,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct SetInfo {
    pub name: String,
    pub source: String,
    pub cases: usize,
}

/// Case counts over a whole report.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, JsonSchema)]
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
        let doc = KatDocument {
            format: KatDocument::FORMAT,
            schema_version: "1",
            providers: &self.providers,
            vector_sets: &self.vector_sets,
            totals: self.totals(),
            results: &self.results,
        };
        crate::schema::to_pretty_json(&doc)
    }

    /// The providers that ran no test: not one of their cases passed or
    /// failed.
    pub fn idle_providers(&self) -> impl Iterator<Item = &str> {
        let ran = |name: &str| self.results.iter().any(|r| r.provider == name && !matches!(r.verdict, Verdict::Skip(_)));
        self.providers.iter().map(|p| p.name.as_str()).filter(move |n| !ran(n))
    }

    /// The providers that skipped some of their cases and ran others, with
    /// the numbers of both.
    pub fn partly_run_providers(&self) -> impl Iterator<Item = (&str, usize, usize)> {
        self.providers.iter().filter_map(|p| {
            let (skipped, ran): (Vec<&CaseResult>, Vec<_>) =
                self.results.iter().filter(|r| r.provider == p.name).partition(|r| matches!(r.verdict, Verdict::Skip(_)));
            (!skipped.is_empty() && !ran.is_empty()).then_some((p.name.as_str(), skipped.len(), ran.len()))
        })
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
        Answer::Unsupported(why) => Verdict::Skip(why.into_owned()),
        Answer::Failed(e) => Verdict::Fail(format!("provider failed: {e}")),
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

/// The verdict for a vector set the harness has no runner for.
fn not_supported(set: &VectorSet) -> (String, Verdict) {
    (set.mode.clone(), Verdict::Skip(format!("{} is not supported by the harness", set.label())))
}

/// Run one test case; returns the operation label and the verdict. Each
/// algorithm has its own module; a new one adds a module and an arm here.
fn run_case(set: &VectorSet, g: &Group, c: &Case<'_>, p: &dyn Provider) -> Result<(String, Verdict), String> {
    match set.algorithm.as_str() {
        "ML-KEM" => mlkem::run_case(set, g, c, p),
        "ML-DSA" => mldsa::run_case(set, g, c, p),
        "SLH-DSA" => slhdsa::run_case(set, g, c, p),
        _ => Ok(not_supported(set)),
    }
}

/// The vector sets the harness has a runner for: (algorithm, mode).
const RUNNABLE: &[(&str, &str)] = &[
    ("ML-KEM", "keyGen"),
    ("ML-KEM", "encapDecap"),
    ("ML-DSA", "keyGen"),
    ("ML-DSA", "sigGen"),
    ("ML-DSA", "sigVer"),
    ("SLH-DSA", "keyGen"),
    ("SLH-DSA", "sigGen"),
    ("SLH-DSA", "sigVer"),
];

/// Refuse sets the harness has no runner for, naming each with its
/// source. Run case by case they would only be skipped, and the run could
/// still pass on the other sets (AQ-15).
pub fn check_runnable(sets: &[(String, VectorSet)]) -> Result<(), String> {
    let refused: Vec<String> = sets
        .iter()
        .filter(|(_, s)| !RUNNABLE.contains(&(s.algorithm.as_str(), s.mode.as_str())))
        .map(|(src, s)| format!("{} ({src})", s.shown_label()))
        .collect();
    if refused.is_empty() {
        Ok(())
    } else {
        Err(format!("the harness has no runner for {}", refused.join(", ")))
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
                    // A provider that panics on one case has failed that
                    // case (THREAT_MODEL T19): the others and the report
                    // still count.
                    let answer = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run_case(set, g, &c, *p)));
                    let (operation, verdict) = match answer {
                        Ok(Ok(x)) => x,
                        Ok(Err(e)) => (set.mode.clone(), Verdict::Fail(format!("malformed test case: {e}"))),
                        Err(_) => (set.mode.clone(), Verdict::Fail("the provider panicked".into())),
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
