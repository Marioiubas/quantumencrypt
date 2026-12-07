//! Fuzz entry points (not part of the library API).
//!
//! Each function takes arbitrary bytes, runs one parser of untrusted input
//! and checks the invariants that must hold for every input; a violation
//! panics, which libFuzzer reports as a crash. The cargo-fuzz targets in
//! `fuzz/` call these, and `crates/aegisq-cli/tests/fuzz_corpus.rs` replays
//! the committed corpora through them on stable Rust.

use crate::acvp::{Case, VectorSet};
use crate::kat::{self, Verdict};
use crate::provider::Provider;

/// A provider that supports nothing: every operation answers *unsupported*
/// (the [`Provider`] defaults). It runs the harness's own handling of a
/// vector set (parameter sets, fields, hex) without any cryptography.
struct Unsupported;

impl Provider for Unsupported {
    fn name(&self) -> &str {
        "fuzz-unsupported"
    }
    fn about(&self) -> &str {
        "supports no operation"
    }
}

/// `VectorSet::from_json` (an ACVP `internalProjection.json`, as `bench kat
/// --vectors` reads from a directory), every field accessor on every case,
/// and a known-answer run against a provider that supports nothing. Such a
/// run has one result per case and never a pass: "cannot test" is never
/// reported as "passed".
pub fn fuzz_acvp(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let Ok(set) = VectorSet::from_json(text) else { return };
    let _ = set.label();
    for g in &set.groups {
        for t in &g.tests {
            let c = Case(t);
            let _ = c.tc_id();
            for key in t.keys() {
                let _ = c.hex(key);
                let _ = c.hex_or_empty(key);
                let _ = c.flag(key);
                let _ = c.text(key);
            }
        }
    }
    let cases = set.cases();
    let report = kat::run(&[("fuzz".into(), set)], &[&Unsupported]);
    assert_eq!(report.results.len(), cases, "one result per case");
    assert!(report.results.iter().all(|r| r.verdict != Verdict::Pass), "a pass from a provider that supports nothing");
    let _ = report.to_json();
    let _ = crate::text::render(&report);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_point_accepts_empty_and_arbitrary_input() {
        for data in [&b""[..], b"\xff", b"{}", br#"{"algorithm":"ML-KEM","mode":"keyGen","revision":"FIPS203","testGroups":[]}"#] {
            fuzz_acvp(data);
        }
    }

    #[test]
    fn embedded_sets_run_without_a_pass() {
        // The smallest embedded set, whole: every case is skipped.
        let (_, json) = crate::EMBEDDED.iter().find(|(n, _)| n.starts_with("SLH-DSA-keyGen")).unwrap();
        fuzz_acvp(json.as_bytes());
    }
}
