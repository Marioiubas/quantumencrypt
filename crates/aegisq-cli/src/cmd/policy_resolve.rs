//! `aegisq policy resolve`: org -> project inheritance of the unified data
//! policy, writing the effective policy and its SHA-256
//! (docs/design/data-policy.md sections 6 and 14). Behind the non-default
//! `experimental-data-policy` feature, outside the stability contract,
//! UNREVIEWED.
//!
//! Scaffold only (docs/PLAN_2.0.md W1-00): the arguments parse, and the
//! command refuses to run (exit 2) until W1-05 lands.

use anyhow::{bail, Result};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(clap::Args)]
// The fields are read once W1-05 implements the command.
#[allow(dead_code)]
pub struct ResolveArgs {
    /// Project data-policy document to resolve.
    child: PathBuf,
    /// The org policy it inherits from. Read from this path only, never fetched.
    #[arg(long, value_name = "FILE", required = true)]
    parent: PathBuf,
    /// Refuse to run (exit 2) unless the org policy's SHA-256 is this (64 hex digits).
    #[arg(long, value_name = "HEX")]
    parent_sha256: Option<String>,
    /// Write the effective policy to this file instead of stdout.
    #[arg(long, short)]
    output: Option<PathBuf>,
}

pub fn run(_a: ResolveArgs) -> Result<ExitCode> {
    bail!("`aegisq policy resolve` is not implemented yet (experimental-data-policy scaffold, docs/PLAN_2.0.md W1-05)")
}
