//! `cargo xtask openssl-report`: check an `aegisq bench kat --format json`
//! report for the OpenSSL 3.5 harness (port of
//! tools/providers/openssl35/check_report.py).
//!
//! `aegisq bench kat` already exits 1 when any case fails. This adds what an
//! exit status cannot show: that the harness (`external:openssl35`) completed
//! its handshake and ran, with at least N passing cases (default 1), no
//! failures, and skips only for pre-hash cases (HashML-DSA and HashSLH-DSA,
//! which OpenSSL 3.5 does not implement). A harness that answered everything
//! "unsupported" would otherwise leave the run green.
//!
//! Exit status: 0 if the report meets all of that, 1 if not (or it cannot be
//! read), 2 on usage errors.

use crate::common::{py_str, read_capped, split_flag};
use serde_json::Value;
use std::path::Path;

const PROVIDER: &str = "external:openssl35";
/// A full-set report is a few MiB; this is far above it.
const MAX_REPORT: u64 = 512 * 1024 * 1024;

const HELP: &str = "usage: cargo xtask openssl-report REPORT [--min-pass N]

Check an `aegisq bench kat --format json` report for the OpenSSL 3.5 harness:
it ran, passed at least N cases (default 1), failed none, and skipped only
pre-hash cases.";

/// (passed, rows, problems) for the harness's rows of `report`.
pub fn problems(report: &Value, min_pass: u64) -> (u64, usize, Vec<String>) {
    let empty = vec![];
    let results = report.get("results").and_then(Value::as_array).unwrap_or(&empty);
    let rows: Vec<&Value> = results.iter().filter(|r| r.get("provider").and_then(Value::as_str) == Some(PROVIDER)).collect();
    let passed = rows.iter().filter(|r| r.get("verdict").and_then(Value::as_str) == Some("pass")).count() as u64;
    let mut out = vec![];
    if rows.is_empty() {
        out.push(format!("no results from {PROVIDER} (did the handshake fail?)"));
    }
    for r in &rows {
        let verdict = r.get("verdict");
        let op = r.get("operation").and_then(Value::as_str).unwrap_or("");
        let where_ = format!("{} {op} {} tc {}", py_str(r.get("vector_set")), py_str(r.get("parameter_set")), py_str(r.get("tc_id")));
        match verdict.and_then(Value::as_str) {
            Some("fail") => out.push(format!("failed: {where_}: {}", py_str(r.get("detail")))),
            Some("skip") if !op.contains("pre-hash") => {
                out.push(format!("skipped other than pre-hash: {where_}: {}", py_str(r.get("detail"))))
            }
            Some("pass" | "skip") => {}
            _ => out.push(format!("unknown verdict {}: {where_}", py_repr(verdict))),
        }
    }
    if passed < min_pass {
        out.push(format!("{PROVIDER} passed {passed} cases, expected at least {min_pass}"));
    }
    (passed, rows.len(), out)
}

/// Python's repr() of a JSON value, for the unknown-verdict message.
fn py_repr(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => format!("'{s}'"),
        other => py_str(other),
    }
}

pub fn main(args: Vec<String>) -> u8 {
    let mut report = None;
    let mut min_pass = 1u64;
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        let (flag, inline) = split_flag(&arg);
        match flag.as_str() {
            "-h" | "--help" => {
                println!("{HELP}");
                return 0;
            }
            "--min-pass" => {
                let Some(v) = inline.or_else(|| it.next()) else {
                    eprintln!("error: --min-pass needs a value\n{HELP}");
                    return 2;
                };
                match v.parse() {
                    Ok(n) => min_pass = n,
                    Err(_) => {
                        eprintln!("error: --min-pass: not a whole number: {v}\n{HELP}");
                        return 2;
                    }
                }
            }
            f if f.starts_with('-') && f != "-" => {
                eprintln!("error: unknown option: {f}\n{HELP}");
                return 2;
            }
            _ if report.is_none() => report = Some(arg),
            _ => {
                eprintln!("error: one report only\n{HELP}");
                return 2;
            }
        }
    }
    let Some(path) = report else {
        eprintln!("error: no report given\n{HELP}");
        return 2;
    };
    let doc = match read_capped(Path::new(&path), MAX_REPORT)
        .and_then(|b| serde_json::from_slice::<Value>(&b).map_err(|e| format!("{path} is not JSON: {e}")))
    {
        Ok(doc) => doc,
        Err(e) => {
            eprintln!("check_report: {e}");
            return 1;
        }
    };
    let (passed, total, found) = problems(&doc, min_pass);
    for p in found.iter().take(50) {
        eprintln!("check_report: {p}");
    }
    if !found.is_empty() {
        return 1;
    }
    println!("check_report: {PROVIDER}: {passed} of {total} cases passed, the rest skipped as pre-hash");
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn row(verdict: &str, op: &str, provider: &str) -> Value {
        json!({"provider": provider, "vector_set": "ML-KEM keyGen", "operation": op,
               "parameter_set": "ML-KEM-768", "tg_id": 1, "tc_id": 1, "verdict": verdict, "detail": "d"})
    }

    fn check(rows: Vec<Value>, min: u64) -> (u64, usize, Vec<String>) {
        problems(&json!({ "results": rows }), min)
    }

    #[test]
    fn passes_and_pre_hash_skips_are_fine() {
        let (p, n, out) = check(
            vec![
                row("pass", "keyGen", PROVIDER),
                row("pass", "keyGen", PROVIDER),
                row("skip", "sigGen external pre-hash deterministic", PROVIDER),
            ],
            2,
        );
        assert_eq!((p, n), (2, 3));
        assert!(out.is_empty(), "{out:?}");
    }

    #[test]
    fn a_failure_fails() {
        let (_, _, out) = check(vec![row("pass", "keyGen", PROVIDER), row("fail", "keyGen", PROVIDER)], 1);
        assert!(out.iter().any(|p| p.starts_with("failed: ML-KEM keyGen keyGen ML-KEM-768 tc 1: d")), "{out:?}");
    }

    #[test]
    fn a_skip_other_than_pre_hash_fails() {
        let (_, _, out) = check(vec![row("pass", "keyGen", PROVIDER), row("skip", "encapsulation", PROVIDER)], 1);
        assert!(out.iter().any(|p| p.contains("other than pre-hash")), "{out:?}");
    }

    #[test]
    fn too_few_passes_fail() {
        let (_, _, out) = check(vec![row("pass", "keyGen", PROVIDER)], 2);
        assert!(out.iter().any(|p| p.contains("expected at least 2")), "{out:?}");
    }

    #[test]
    fn no_harness_rows_fail() {
        let (_, _, out) = check(vec![row("pass", "keyGen", "aws-lc-rs")], 1);
        assert!(out.iter().any(|p| p.contains("no results")), "{out:?}");
    }

    #[test]
    fn other_providers_are_ignored() {
        let (_, _, out) =
            check(vec![row("pass", "keyGen", PROVIDER), row("fail", "keyGen", "aws-lc-rs"), row("skip", "x", "rustcrypto")], 1);
        assert!(out.is_empty(), "{out:?}");
    }

    #[test]
    fn an_unknown_verdict_fails() {
        let (_, _, out) = check(vec![row("pass", "keyGen", PROVIDER), row("maybe", "keyGen", PROVIDER)], 1);
        assert!(out.iter().any(|p| p.starts_with("unknown verdict 'maybe'")), "{out:?}");
    }

    #[test]
    fn exit_codes() {
        let dir = crate::common::TempDir::new("openssl-report");
        let good = dir.0.join("good.json");
        std::fs::write(&good, json!({"results": [row("pass", "keyGen", PROVIDER)]}).to_string()).unwrap();
        let bad = dir.0.join("bad.json");
        std::fs::write(&bad, "{").unwrap();
        let s = |p: &std::path::Path| p.display().to_string();
        assert_eq!(main(vec![s(&good)]), 0);
        assert_eq!(main(vec![s(&good), "--min-pass".into(), "2".into()]), 1);
        assert_eq!(main(vec![s(&good), "--min-pass=x".into()]), 2);
        assert_eq!(main(vec![s(&bad)]), 1);
        assert_eq!(main(vec![s(&dir.0.join("missing.json"))]), 1);
        assert_eq!(main(vec![]), 2);
        assert_eq!(main(vec![s(&good), "--bogus".into()]), 2);
    }
}
