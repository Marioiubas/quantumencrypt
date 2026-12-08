//! `aegisq policy resolve`: org -> project inheritance of the unified data
//! policy, writing the effective policy and its SHA-256
//! (docs/design/data-policy.md sections 6 and 14; docs/PLAN_2.0.md W1-05).
//! Behind the non-default `experimental-data-policy` feature, outside the
//! stability contract, UNREVIEWED.
//!
//! Both files are read from the paths named, size-capped, and never
//! fetched. The project must pin the org's SHA-256 in `extends`; with
//! `--parent-sha256` the org file must also have that digest. The checks are
//! `aegisq_policy::data::resolve`: the closed list of section 6.2 and the
//! outcome-based tightening check (threat rows P24, P25).
//!
//! Exit 0: the effective policy is written (stdout, or `--output`, created
//! owner-only), and its SHA-256 is printed on stderr. Exit 2: usage errors,
//! a file that does not parse, a parent that is not the pinned one, or a
//! project that goes beyond its org; every refusal is listed and nothing is
//! written.

use super::write_out;
use aegisq_policy::data::{format, resolve};
use aegisq_policy::rules::sha256_hex;
use anyhow::{bail, Context, Result};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(clap::Args)]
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

pub fn run(a: ResolveArgs) -> Result<ExitCode> {
    let expected = match &a.parent_sha256 {
        Some(e) => {
            let e = e.trim();
            if e.len() != 64 || !e.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!("--parent-sha256 must be 64 hexadecimal digits");
            }
            Some(e.to_ascii_lowercase())
        }
        None => None,
    };
    let parent = format::read_bytes(&a.parent).with_context(|| format!("org data-policy file {}", a.parent.display()))?;
    let child = format::read_bytes(&a.child).with_context(|| format!("project data-policy file {}", a.child.display()))?;
    if let Some(expected) = expected {
        let actual = sha256_hex(&parent);
        if actual != expected {
            bail!("the org policy's SHA-256 is {actual}, but --parent-sha256 is {expected}; nothing was resolved");
        }
    }
    let r = resolve::resolve(&parent, &child)?;
    match &a.output {
        Some(p) => write_out(p, &r.text)?,
        None => print!("{}", r.text),
    }
    eprintln!(
        "aegisq: effective policy SHA-256 {} (experimental, UNREVIEWED; org {}, project {})",
        r.sha256, r.parent_sha256, r.child_sha256
    );
    Ok(ExitCode::SUCCESS)
}
