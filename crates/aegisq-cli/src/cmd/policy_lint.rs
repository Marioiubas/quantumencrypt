//! `aegisq policy lint`: check a unified data-policy document
//! (`kind = "aegisq-policy"`, `schema_version = 2`) or an org-pinned waiver
//! file (`kind = "aegisq-policy-waivers"`; docs/design/data-policy.md
//! sections 12 and 14). Behind the non-default `experimental-data-policy`
//! feature, outside the stability contract, UNREVIEWED.
//!
//! The document (and `--parent`, when given) is read from the paths named,
//! size-capped, and never fetched. Exit 0: no lint error. Exit 1: at least
//! one lint error. Exit 2: usage errors, a document that does not parse
//! (unknown keys, caps, a waiver in a project file, ...), or a parent whose
//! SHA-256 is not the one the document pins. The output names each file's
//! SHA-256 and the lint date; it repeats only validated ids, names and dates
//! from the documents.

use super::{now_utc, write_out};
use aegisq_policy::data::format;
use aegisq_policy::data::lint::{self, LintReport};
use aegisq_policy::rules;
use anyhow::{Context, Result};
use clap::ValueEnum;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Clone, Copy, ValueEnum)]
pub enum LintFormat {
    Text,
    Json,
}

#[derive(clap::Args)]
pub struct LintArgs {
    /// Data-policy document (TOML, kind = "aegisq-policy", schema_version = 2) or waiver file (kind = "aegisq-policy-waivers").
    policy: PathBuf,
    /// The org policy the document inherits from, for the checks against it. Read from this path only, never fetched.
    #[arg(long, value_name = "FILE")]
    parent: Option<PathBuf>,
    /// Judge review_by and waiver dates as of this date (YYYY-MM-DD). Defaults to today (UTC).
    #[arg(long, value_name = "DATE")]
    as_of: Option<String>,
    /// Output format.
    #[arg(long, short, value_enum, default_value = "text")]
    format: LintFormat,
    /// Write the output to this file instead of stdout.
    #[arg(long, short)]
    output: Option<PathBuf>,
}

pub fn run(a: LintArgs) -> Result<ExitCode> {
    let as_of = match &a.as_of {
        Some(s) => rules::parse_date(s).map_err(|e| anyhow::anyhow!("--as-of: {e}"))?,
        None => now_utc().date(),
    };
    let doc = format::read_file(&a.policy).with_context(|| format!("data-policy file {}", a.policy.display()))?;
    let parent = match &a.parent {
        Some(p) => Some(format::read_file(p).with_context(|| format!("parent data-policy file {}", p.display()))?),
        None => None,
    };
    let mut report = lint::lint(&doc, parent.as_ref(), as_of)?;
    report.file = Some(a.policy.display().to_string());
    if let (Some(info), Some(p)) = (report.parent.as_mut(), &a.parent) {
        info.file = Some(p.display().to_string());
    }

    let out = match a.format {
        LintFormat::Text => to_text(&report),
        LintFormat::Json => report.to_json(),
    };
    match &a.output {
        Some(p) => write_out(p, &out)?,
        None => print!("{out}"),
    }
    if report.errors > 0 {
        eprintln!("aegisq: {} lint error(s)", report.errors);
        return Ok(ExitCode::from(1));
    }
    Ok(ExitCode::SUCCESS)
}

/// File paths come from the command line; replace control characters so a
/// crafted name cannot rewrite the terminal.
fn clean(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { '?' } else { c }).collect()
}

fn to_text(r: &LintReport) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "aegisq policy lint (experimental, UNREVIEWED)");
    let _ = writeln!(s, "File:     {}", clean(r.file.as_deref().unwrap_or("-")));
    let _ = writeln!(s, "SHA-256:  {}", r.sha256);
    let level = r.level.map(|l| format!(" ({l})")).unwrap_or_default();
    let _ = writeln!(s, "Kind:     {}{level}", r.kind);
    if let Some(n) = &r.name {
        let _ = writeln!(s, "Name:     {}", clean(n));
    }
    let _ = writeln!(s, "As of:    {}", r.as_of);
    if let Some(p) = &r.parent {
        let _ = writeln!(s, "Parent:   {} (SHA-256 {})", clean(p.file.as_deref().unwrap_or("-")), p.sha256);
    }
    if !r.destinations.is_empty() {
        let _ = writeln!(s, "\nDestinations (operator-declared attributes, never verified by AegisQ):");
        for d in &r.destinations {
            let lapsed = if d.lapsed {
                format!(
                    " [lapsed after {}: declared retention {}, training_use {}]",
                    d.review_by, d.declared_retention, d.declared_training_use
                )
            } else {
                format!(" (review by {})", d.review_by)
            };
            let _ = writeln!(s, "  {}: retention {}, training_use {}{lapsed}", d.id, d.retention, d.training_use);
        }
    }
    if !r.waivers.is_empty() {
        let _ = writeln!(s, "\nWaivers:");
        for w in &r.waivers {
            let state = if w.expired { "expired".to_string() } else { format!("{} day(s) left", w.days_left) };
            let _ = writeln!(s, "  {}: {} to {} ({state}), approved by {}", w.id, w.granted_on, w.until, clean(&w.approved_by));
        }
    }
    let _ = writeln!(s, "\nFindings:");
    if r.findings.is_empty() {
        let _ = writeln!(s, "  none");
    }
    for f in &r.findings {
        let _ = writeln!(s, "  {:<7} {} {}: {}", f.severity.label(), f.code, f.location, f.message);
    }
    let _ = writeln!(s, "\nResult: {} error(s), {} warning(s), {} note(s)", r.errors, r.warnings, r.notes);
    s
}
