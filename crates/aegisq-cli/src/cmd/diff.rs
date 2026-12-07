//! `aegisq diff`: compare two AegisQ JSON reports.

use super::{parse_priority, write_out};
use aegisq_report::diff;
use anyhow::{bail, Context, Result};
use clap::ValueEnum;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Clone, Copy, ValueEnum)]
pub enum DiffFormat {
    Text,
    Json,
    Markdown,
}

#[derive(clap::Args)]
pub struct DiffArgs {
    /// Earlier AegisQ JSON report.
    before: PathBuf,
    /// Later AegisQ JSON report.
    after: PathBuf,
    /// Output format.
    #[arg(long, short, value_enum, default_value = "text")]
    format: DiffFormat,
    /// Write the output to this file instead of stdout.
    #[arg(long, short)]
    output: Option<PathBuf>,
    /// Also list findings that did not change.
    #[arg(long)]
    include_unchanged: bool,
    /// Exit with status 1 if any new, worsened or unsuppressed finding is at or above this priority.
    #[arg(long)]
    fail_on_new: Option<String>,
    /// Accepted for symmetry with `scan --reproducible`. Diff output holds no
    /// clock or random values, so it is always byte-identical for the same
    /// two reports.
    #[arg(long)]
    reproducible: bool,
}

fn read_snapshot(path: &Path) -> Result<diff::Snapshot> {
    let s = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    if s.contains("\"bomFormat\"") {
        bail!("{} is a CBOM; aegisq diff needs AegisQ JSON reports (aegisq scan --json FILE)", path.display());
    }
    diff::Snapshot::from_json(&s).with_context(|| format!("{} is not an AegisQ JSON report", path.display()))
}

pub fn run(a: DiffArgs) -> Result<ExitCode> {
    // Nothing to fix for --reproducible: see its help text.
    let _ = a.reproducible;
    let fail_on = a.fail_on_new.as_deref().map(parse_priority).transpose()?;
    let before = read_snapshot(&a.before)?;
    let after = read_snapshot(&a.after)?;
    let d = diff::diff(&before, &after, a.include_unchanged);
    let out = match a.format {
        DiffFormat::Text => diff::to_text(&d),
        DiffFormat::Json => d.to_json(),
        DiffFormat::Markdown => diff::to_markdown(&d),
    };
    match &a.output {
        Some(p) => write_out(p, &out)?,
        None => print!("{out}"),
    }
    if let Some(threshold) = fail_on {
        let hits = d.regressions_at_or_above(threshold);
        if hits > 0 {
            eprintln!("aegisq: {hits} new or worsened finding(s) at or above '{}'", threshold.label());
            return Ok(ExitCode::from(1));
        }
    }
    Ok(ExitCode::SUCCESS)
}
