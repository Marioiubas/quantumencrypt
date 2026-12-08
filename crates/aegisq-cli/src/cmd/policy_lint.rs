//! `aegisq policy lint`: check a unified data-policy document
//! (`kind = "aegisq-policy"`, `schema_version = 2`; docs/design/data-policy.md
//! sections 12 and 14). Behind the non-default `experimental-data-policy`
//! feature, outside the stability contract, UNREVIEWED.
//!
//! Scaffold only (docs/PLAN_2.0.md W1-00): the arguments parse, and the
//! command refuses to run (exit 2) until W1-04 lands.

use anyhow::{bail, Result};
use clap::ValueEnum;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Clone, Copy, ValueEnum)]
pub enum LintFormat {
    Text,
    Json,
}

#[derive(clap::Args)]
// The fields are read once W1-04 implements the command.
#[allow(dead_code)]
pub struct LintArgs {
    /// Data-policy document (TOML, kind = "aegisq-policy", schema_version = 2).
    policy: PathBuf,
    /// The org policy the document inherits from, for the checks against it. Read from this path only, never fetched.
    #[arg(long, value_name = "FILE")]
    parent: Option<PathBuf>,
    /// Output format.
    #[arg(long, short, value_enum, default_value = "text")]
    format: LintFormat,
    /// Write the output to this file instead of stdout.
    #[arg(long, short)]
    output: Option<PathBuf>,
}

pub fn run(_a: LintArgs) -> Result<ExitCode> {
    bail!("`aegisq policy lint` is not implemented yet (experimental-data-policy scaffold, docs/PLAN_2.0.md W1-04)")
}
