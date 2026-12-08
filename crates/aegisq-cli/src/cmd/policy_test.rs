//! `aegisq policy test`: replay decision fixtures against a data policy
//! offline, with coverage and a baseline decision diff
//! (docs/design/data-policy.md section 11). Behind the non-default
//! `experimental-data-policy` feature, outside the stability contract,
//! UNREVIEWED.
//!
//! Scaffold only (docs/PLAN_2.0.md W1-00): the arguments parse, and the
//! command refuses to run (exit 2) until W1-06 lands.

use anyhow::{bail, Result};
use clap::ValueEnum;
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
// The fields are read once W1-06 implements the command.
#[allow(dead_code)]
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

pub fn run(_a: TestArgs) -> Result<ExitCode> {
    bail!("`aegisq policy test` is not implemented yet (experimental-data-policy scaffold, docs/PLAN_2.0.md W1-06)")
}
