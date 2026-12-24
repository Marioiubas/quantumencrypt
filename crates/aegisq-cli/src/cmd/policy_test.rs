//! `aegisq policy test`: replay decision fixtures against a data policy
//! offline, with coverage and a baseline decision diff
//! (docs/design/data-policy.md section 11; docs/PLAN_2.0.md W1-06). Behind
//! the non-default `experimental-data-policy` feature, outside the
//! stability contract, UNREVIEWED.
//!
//! The policy (an org or effective policy, or a project with `--parent`,
//! resolved in memory as `aegisq policy resolve` would), the fixtures and the
//! baseline are read from the paths named, size-capped, and never fetched.
//! With `--policy-sha256` the policy file must have that digest; a fixture's
//! `policy_sha256` must name the policy tested (the effective one, for a
//! project). The decisions are `aegisq_policy::data::engine`; the run,
//! coverage and baseline diff are `aegisq_policy::data::replay`.
//!
//! Exit 0: every case got its expected decision (and the coverage and
//! change gates, when asked for, hold). Exit 1: a case did not, a rule is
//! uncovered under `--require-coverage`, or a decision changed against
//! `--baseline` in the direction `--fail-on-change` names. Exit 2: usage,
//! parse or pin errors, and fixtures with credential-shaped text; nothing is
//! written. The same codes as `diff` and `policy check`.

use super::{now_utc, read_capped, write_out};
use aegisq_policy::data::format::{self, Document, Level};
use aegisq_policy::data::replay::{self, ChangeKind, FailOnChange as Gate, ParentInfo, PolicyInfo, TestReport};
use aegisq_policy::data::{engine, fixture, resolve};
use aegisq_policy::rules::{self, sha256_hex};
use anyhow::{bail, Context, Result};
use clap::ValueEnum;
use serde_json::{json, Value};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Clone, Copy, ValueEnum)]
pub enum TestFormat {
    Text,
    Json,
    Sarif,
    Markdown,
}

/// Which decision changes against `--baseline` fail the run: `loosening`, a
/// decision that became less restrictive or a removed or renamed case;
/// `any`, any changed decision. (Variant doc comments would change how
/// `--help` lists the values.)
#[derive(Clone, Copy, ValueEnum)]
pub enum FailOnChange {
    Loosening,
    Any,
}

#[derive(clap::Args)]
pub struct TestArgs {
    /// Fixture files (TOML): request facts and the expected decision of each case.
    #[arg(required = true)]
    fixtures: Vec<PathBuf>,
    /// Effective or project data policy to test.
    #[arg(long, value_name = "FILE", required = true)]
    policy: PathBuf,
    /// The org policy a project policy inherits from. Read from this path only, never fetched.
    #[arg(long, value_name = "FILE")]
    parent: Option<PathBuf>,
    /// Evaluate dates as of this day (YYYY-MM-DD). Defaults to today (UTC).
    #[arg(long)]
    as_of: Option<String>,
    /// Refuse to run (exit 2) unless the policy's SHA-256 is this (64 hex digits).
    #[arg(long, value_name = "HEX")]
    policy_sha256: Option<String>,
    /// Output format.
    #[arg(long, short, value_enum, default_value = "text")]
    format: TestFormat,
    /// Write the output to this file instead of stdout.
    #[arg(long, short)]
    output: Option<PathBuf>,
    /// Decisions of an earlier run, read from the protected base branch, to compare with.
    #[arg(long, value_name = "FILE")]
    baseline: Option<PathBuf>,
    /// Exit with status 1 when a decision changed against --baseline in this direction.
    #[arg(long, value_enum)]
    fail_on_change: Option<FailOnChange>,
    /// Exit with status 1 when a flow rule, limit, waiver or built-in invariant is not exercised by any case.
    #[arg(long)]
    require_coverage: bool,
}

pub fn run(a: TestArgs) -> Result<ExitCode> {
    // Usage errors first, then the policy (and its pin), the fixtures and the
    // baseline; nothing is evaluated or written before all of them load.
    let as_of = match &a.as_of {
        Some(s) => rules::parse_date(s).map_err(|e| anyhow::anyhow!("--as-of: {e}"))?,
        None => now_utc().date(),
    };
    let expected = match &a.policy_sha256 {
        Some(e) => {
            let e = e.trim();
            if e.len() != 64 || !e.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!("--policy-sha256 must be 64 hexadecimal digits");
            }
            Some(e.to_ascii_lowercase())
        }
        None => None,
    };
    if a.fail_on_change.is_some() && a.baseline.is_none() {
        bail!("--fail-on-change needs --baseline (the decisions of the protected base branch)");
    }

    let bytes = format::read_bytes(&a.policy).with_context(|| format!("data-policy file {}", a.policy.display()))?;
    if let Some(expected) = &expected {
        let actual = sha256_hex(&bytes);
        if actual != *expected {
            bail!("the policy's SHA-256 is {actual}, but --policy-sha256 is {expected}; nothing was tested");
        }
    }
    let policy_file = Some(a.policy.display().to_string());
    let (policy, info) = match &a.parent {
        Some(parent) => {
            let pb = format::read_bytes(parent).with_context(|| format!("org data-policy file {}", parent.display()))?;
            let r = resolve::resolve(&pb, &bytes).context("resolving the project against --parent")?;
            let info = PolicyInfo {
                file: policy_file,
                sha256: r.sha256.clone(),
                level: Level::Effective.label(),
                name: r.policy.file.name.clone(),
                parent: Some(ParentInfo { file: Some(parent.display().to_string()), sha256: r.parent_sha256.clone() }),
            };
            (r.policy, info)
        }
        None => match format::parse(&bytes).with_context(|| format!("data-policy file {}", a.policy.display()))? {
            Document::Policy(p) => {
                let info = PolicyInfo {
                    file: policy_file,
                    sha256: p.sha256.clone(),
                    level: p.level().label(),
                    name: p.file.name.clone(),
                    // The org policy that an effective policy carries, so
                    // that a reader can see which one it was (U10b-9).
                    parent: p.org.as_ref().map(|o| ParentInfo { file: None, sha256: o.sha256.clone() }),
                };
                (p, info)
            }
            Document::Waivers(_) => bail!("{} is a waiver file, not a data policy", a.policy.display()),
        },
    };
    if policy.waiver_file_sha256().is_some() {
        eprintln!(
            "aegisq: note: the policy pins a separate waiver file (waivers.file_sha256); `policy test` does not read it, \
             so its waivers are not applied and the decisions are reported as without them"
        );
    }

    let mut fixtures = Vec::with_capacity(a.fixtures.len());
    for path in &a.fixtures {
        let f = fixture::read_file(path).with_context(|| format!("fixture file {}", path.display()))?;
        fixtures.push((path.display().to_string(), f));
    }
    let baseline_bytes = match &a.baseline {
        Some(b) => Some(read_capped(b, replay::MAX_BASELINE_BYTES as u64).with_context(|| format!("baseline {}", b.display()))?),
        None => None,
    };

    let report = replay::run(replay::Run {
        policy: &policy,
        policy_info: info,
        fixtures: &fixtures,
        as_of,
        baseline: baseline_bytes.as_deref().map(|b| (b, a.baseline.as_ref().map(|p| p.display().to_string()))),
        require_coverage: a.require_coverage,
        fail_on_change: a.fail_on_change.map(|f| match f {
            FailOnChange::Loosening => Gate::Loosening,
            FailOnChange::Any => Gate::Any,
        }),
    })?;

    let out = match a.format {
        TestFormat::Text => to_text(&report),
        TestFormat::Json => report.to_json(),
        TestFormat::Sarif => serde_json::to_string_pretty(&to_sarif(&report)).expect("SARIF serialises") + "\n",
        TestFormat::Markdown => to_markdown(&report),
    };
    match &a.output {
        Some(p) => write_out(p, &out)?,
        None => print!("{out}"),
    }
    if !report.passed {
        let s = &report.summary;
        let mut why = Vec::new();
        if s.failed > 0 {
            why.push(format!("{} case(s) failed", s.failed));
        }
        if report.coverage.required && s.uncovered > 0 {
            why.push(format!("{} rule(s) uncovered (--require-coverage)", s.uncovered));
        }
        if report.change_gate_failed() {
            why.push("decisions changed against the baseline (--fail-on-change)".to_string());
        }
        eprintln!("aegisq: policy test failed: {}", why.join("; "));
        return Ok(ExitCode::from(1));
    }
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------------------
// Rendering. Every string comes from validated ids, enums, digests and dates,
// or from a path given on the command line (control characters replaced).

fn clean(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { '?' } else { c }).collect()
}

fn cell(s: &str) -> String {
    clean(s).replace('|', "\\|")
}

fn decision_line(c: &replay::CaseResult) -> String {
    let d = &c.decision;
    let mut s = format!("{} (would be {}, mode {})", d.outcome.label(), d.would_be.label(), d.mode.label());
    if !d.transforms.is_empty() {
        let _ = write!(s, ", transform {}", engine::transforms_label(&d.transforms));
    }
    if let Some(r) = &d.reroute_to {
        let _ = write!(s, ", to {r}");
    }
    let _ = write!(s, ", rule {}", d.rule());
    if !d.waivers.is_empty() {
        let _ = write!(s, ", waivers {}", d.waivers.join(", "));
    }
    s
}

fn outcome_pair(c: &Option<replay::Compared>) -> String {
    match c {
        Some(c) => {
            let mut s = format!("{}/{}", c.outcome.label(), c.would_be.label());
            if let Some(r) = &c.reroute_to {
                let _ = write!(s, " to {r}");
            }
            if c.transform != "none" {
                let _ = write!(s, " {}", c.transform);
            }
            s
        }
        None => "-".to_string(),
    }
}

fn verdict(r: &TestReport) -> String {
    let s = &r.summary;
    format!(
        "{}: {} case(s), {} passed, {} failed, {} uncovered{}",
        if r.passed { "passed" } else { "FAILED" },
        s.cases,
        s.passed,
        s.failed,
        s.uncovered,
        match &r.baseline {
            Some(b) => {
                format!(", {} loosening, {} tightening in {} case(s) compared with the baseline", b.loosening, b.tightening, b.compared)
            }
            None => String::new(),
        }
    )
}

fn to_text(r: &TestReport) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "aegisq policy test (experimental, UNREVIEWED)");
    let _ = writeln!(o, "Policy:   {} ({}, SHA-256 {})", clean(r.policy.file.as_deref().unwrap_or("-")), r.policy.level, r.policy.sha256);
    if let Some(p) = &r.policy.parent {
        let _ = writeln!(o, "Parent:   {} (SHA-256 {})", clean(p.file.as_deref().unwrap_or("-")), p.sha256);
    }
    for f in &r.fixtures {
        let _ = writeln!(o, "Fixtures: {} ({} case(s), SHA-256 {})", clean(&f.file), f.cases, f.sha256);
    }
    let _ = writeln!(o, "As of:    {} (unless a case gives its own date)", r.as_of);
    let _ = writeln!(o, "\nCases:");
    for c in &r.cases {
        let _ = writeln!(o, "  {:<4} {}: {}", if c.passed { "ok" } else { "FAIL" }, c.id, decision_line(c));
        for m in &c.mismatches {
            let _ = writeln!(o, "         {m}");
        }
        if let Some(n) = &c.note {
            let _ = writeln!(o, "         note: {n}");
        }
    }
    let _ = writeln!(o, "\nCoverage{}:", if r.coverage.required { " (required)" } else { "" });
    let uncovered: Vec<_> = r.coverage.items.iter().filter(|i| !i.exercised).collect();
    if uncovered.is_empty() {
        let _ = writeln!(o, "  every flow, limit, waiver and built-in invariant was exercised");
    }
    for i in uncovered {
        let _ = writeln!(o, "  not exercised: {} {}", i.kind, i.id);
    }
    for i in r.coverage.items.iter().filter(|i| i.always_overridden) {
        let _ = writeln!(o, "  matched, but overridden in every case: {} {}", i.kind, i.id);
    }
    if let Some(b) = &r.baseline {
        let _ = writeln!(o, "\nBaseline: {} (SHA-256 {})", clean(b.file.as_deref().unwrap_or("-")), b.sha256);
        if b.changes.is_empty() {
            let _ = writeln!(o, "  no decision changed");
        }
        for c in &b.changes {
            let _ = writeln!(o, "  {:<10} {}: {} -> {}", c.change.label(), c.id, outcome_pair(&c.before), outcome_pair(&c.after));
        }
    }
    let _ = writeln!(o, "\nResult: {}", verdict(r));
    let _ = writeln!(o);
    for n in &r.notes {
        let _ = writeln!(o, "Note: {n}");
    }
    o
}

fn to_markdown(r: &TestReport) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "# Policy test (experimental, UNREVIEWED)\n");
    let _ = writeln!(o, "| | |\n|---|---|");
    let _ = writeln!(o, "| Policy | `{}` ({}) |", cell(r.policy.file.as_deref().unwrap_or("-")), r.policy.level);
    let _ = writeln!(o, "| Policy SHA-256 | `{}` |", r.policy.sha256);
    if let Some(p) = &r.policy.parent {
        let _ = writeln!(o, "| Parent | `{}` (SHA-256 `{}`) |", cell(p.file.as_deref().unwrap_or("-")), p.sha256);
    }
    for f in &r.fixtures {
        let _ = writeln!(o, "| Fixtures | `{}` ({} case(s), SHA-256 `{}`) |", cell(&f.file), f.cases, f.sha256);
    }
    let _ = writeln!(o, "| As of | {} |", r.as_of);
    let _ = writeln!(o, "| Result | {} |\n", cell(&verdict(r)));
    let _ = writeln!(o, "## Cases\n\n| Result | Case | Outcome | Would be | Mode | Rule | Mismatches |\n|---|---|---|---|---|---|---|");
    for c in &r.cases {
        let d = &c.decision;
        let mut outcome = d.outcome.label().to_string();
        if !d.transforms.is_empty() {
            let _ = write!(outcome, " ({})", engine::transforms_label(&d.transforms));
        }
        if let Some(t) = &d.reroute_to {
            let _ = write!(outcome, " to `{t}`");
        }
        let _ = writeln!(
            o,
            "| {} | `{}` | {} | {} | {} | `{}` | {} |",
            if c.passed { "ok" } else { "**FAIL**" },
            c.id,
            outcome,
            d.would_be.label(),
            d.mode.label(),
            d.rule(),
            cell(&c.mismatches.iter().cloned().chain(c.note.iter().map(|n| format!("note: {n}"))).collect::<Vec<_>>().join("; "))
        );
    }
    let _ = writeln!(o, "\n## Coverage\n");
    let uncovered: Vec<_> = r.coverage.items.iter().filter(|i| !i.exercised).collect();
    if uncovered.is_empty() {
        let _ = writeln!(o, "Every flow, limit, waiver and built-in invariant was exercised.");
    } else {
        let _ = writeln!(o, "| Kind | Not exercised |\n|---|---|");
        for i in uncovered {
            let _ = writeln!(o, "| {} | `{}` |", i.kind, i.id);
        }
    }
    let overridden: Vec<_> = r.coverage.items.iter().filter(|i| i.always_overridden).map(|i| format!("`{}`", i.id)).collect();
    if !overridden.is_empty() {
        let _ = writeln!(o, "\nMatched, but overridden by a more restrictive rule in every case: {}.", overridden.join(", "));
    }
    if let Some(b) = &r.baseline {
        let _ = writeln!(o, "\n## Decision changes against the baseline\n");
        let _ = writeln!(o, "Baseline `{}` (SHA-256 `{}`).\n", cell(b.file.as_deref().unwrap_or("-")), b.sha256);
        if b.changes.is_empty() {
            let _ = writeln!(o, "No decision changed.");
        } else {
            let _ = writeln!(o, "| Change | Case | Before | After |\n|---|---|---|---|");
            for c in &b.changes {
                let _ = writeln!(o, "| {} | `{}` | {} | {} |", c.change.label(), c.id, outcome_pair(&c.before), outcome_pair(&c.after));
            }
        }
    }
    let _ = writeln!(o, "\n## How to read this\n");
    for n in &r.notes {
        let _ = writeln!(o, "- {n}");
    }
    let _ = writeln!(
        o,
        "- A *loosening* is a decision that became less restrictive (`deny > reroute > allow-with-transform > warn > allow`); \
         a removed or renamed case, and a change the order cannot rank, count as one. Read the baseline from the protected base branch."
    );
    o
}

fn sarif_level(gating: bool) -> &'static str {
    if gating {
        "error"
    } else {
        "warning"
    }
}

/// SARIF 2.1.0: one result per failing case, per uncovered rule and per
/// decision change against the baseline, located in the fixture file (or
/// the policy file).
fn to_sarif(r: &TestReport) -> Value {
    let rules = json!([
        {"id": "aegisq.policy-test.case-failed", "shortDescription": {"text": "A fixture case did not get its expected decision."}},
        {"id": "aegisq.policy-test.uncovered", "shortDescription": {"text": "A flow, limit, waiver or built-in invariant that no case exercised."}},
        {"id": "aegisq.policy-test.decision-changed", "shortDescription": {"text": "A decision changed against the baseline."}},
    ]);
    let policy_file = r.policy.file.clone().unwrap_or_default();
    let loc = |uri: &str| json!([{"physicalLocation": {"artifactLocation": {"uri": uri}}}]);
    let mut results = Vec::new();
    for c in r.cases.iter().filter(|c| !c.passed) {
        results.push(json!({
            "ruleId": "aegisq.policy-test.case-failed",
            "ruleIndex": 0,
            "level": "error",
            "message": {"text": format!("Case {}: {}.", c.id, c.mismatches.join("; "))},
            "locations": loc(&c.fixture),
            "properties": {"case": c.id, "outcome": c.decision.outcome.label(), "expected": c.expect.outcome.label()},
        }));
    }
    for i in r.coverage.items.iter().filter(|i| !i.exercised) {
        results.push(json!({
            "ruleId": "aegisq.policy-test.uncovered",
            "ruleIndex": 1,
            "level": sarif_level(r.coverage.required),
            "message": {"text": format!("No case exercised {} {}.", i.kind, i.id)},
            "locations": loc(&policy_file),
            "properties": {"kind": i.kind, "id": i.id},
        }));
    }
    if let Some(b) = &r.baseline {
        for c in b.changes.iter().filter(|c| c.change != ChangeKind::Added) {
            let gated = match b.fail_on_change {
                Some("loosening") => c.change.loosens(),
                Some("any") => true,
                _ => false,
            };
            let fixture = r.cases.iter().find(|x| x.id == c.id).map_or(policy_file.clone(), |x| x.fixture.clone());
            results.push(json!({
                "ruleId": "aegisq.policy-test.decision-changed",
                "ruleIndex": 2,
                "level": sarif_level(gated),
                "message": {"text": format!("Case {}: {} ({} -> {}).", c.id, c.change.label(), outcome_pair(&c.before), outcome_pair(&c.after))},
                "locations": loc(&fixture),
                "properties": {"case": c.id, "change": c.change.label()},
            }));
        }
    }
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "AegisQ policy test (experimental, UNREVIEWED)",
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": "https://github.com/marioiubas/quantumencrypt",
                "rules": rules,
            }},
            "properties": {
                "status": r.status,
                "policySha256": r.policy.sha256,
                "asOf": r.as_of,
                "passed": r.passed,
            },
            "results": results,
        }],
    })
}
