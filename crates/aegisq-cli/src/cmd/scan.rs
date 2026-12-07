//! `aegisq scan`: discovery over a directory or file.

use super::{emit, now_utc, parse_priority, resolve_policy, OutputArgs, PolicyArgs};
use aegisq_discovery::{scan, ScanOptions};
use aegisq_policy::assess_all;
use aegisq_report::Report;
use anyhow::{bail, Context, Result};
use std::path::PathBuf;
use std::process::ExitCode;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

#[derive(clap::Args)]
pub struct ScanArgs {
    /// Directory or file to scan.
    path: PathBuf,
    #[command(flatten)]
    out: OutputArgs,
    #[command(flatten)]
    policy: PolicyArgs,
    /// Exclude paths matching this glob (relative to the scan root). Repeatable.
    #[arg(long)]
    exclude: Vec<String>,
    /// Also scan vendored, dependency and build directories.
    #[arg(long)]
    include_vendored: bool,
    /// Ignore `aegisq:ignore` comments, to audit what has been suppressed.
    #[arg(long)]
    no_suppressions: bool,
    /// Use line rules only: no tree-sitter parsing of Python, Java or Go.
    #[arg(long)]
    no_syntax: bool,
    /// Byte-identical output for the same input: the clock (report time and
    /// certificate lifetimes) is fixed to SOURCE_DATE_EPOCH, or to
    /// 1970-01-01T00:00:00Z when it is unset, and the CBOM serial number is
    /// derived from the CBOM's content. Setting SOURCE_DATE_EPOCH alone has
    /// the same effect.
    #[arg(long)]
    reproducible: bool,
}

/// The scan clock, and whether output must be reproducible. SOURCE_DATE_EPOCH
/// (https://reproducible-builds.org/specs/source-date-epoch/), when set and
/// not empty, fixes the clock and implies `--reproducible`; a malformed value
/// is a usage error. `--reproducible` without it fixes the clock at the Unix
/// epoch.
fn scan_clock(reproducible: bool) -> Result<(OffsetDateTime, bool)> {
    let raw = match std::env::var("SOURCE_DATE_EPOCH") {
        Ok(v) if v.is_empty() => None,
        Ok(v) => Some(v),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => bail!("SOURCE_DATE_EPOCH is not valid UTF-8"),
    };
    match raw {
        Some(v) => {
            let t = Some(&v)
                .filter(|v| v.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|v| v.parse::<i64>().ok())
                .and_then(|secs| OffsetDateTime::from_unix_timestamp(secs).ok())
                .with_context(|| format!("SOURCE_DATE_EPOCH must be a whole number of seconds since 1970-01-01T00:00:00Z, got {v:?}"))?;
            Ok((t, true))
        }
        None if reproducible => {
            eprintln!(
                "aegisq: --reproducible without SOURCE_DATE_EPOCH: the clock is fixed at 1970-01-01T00:00:00Z, \
                 so certificate lifetimes are measured from that date; set SOURCE_DATE_EPOCH to assess at another time"
            );
            Ok((OffsetDateTime::UNIX_EPOCH, true))
        }
        None => Ok((now_utc(), false)),
    }
}

pub fn run(a: ScanArgs) -> Result<ExitCode> {
    // Validate output flags before doing any work.
    parse_priority(&a.out.min_priority)?;
    a.out.fail_on.as_deref().map(parse_priority).transpose()?;
    let (policy, policy_path) = resolve_policy(&a.policy, Some(&a.path))?;
    let (now, reproducible) = scan_clock(a.reproducible)?;

    let opts = ScanOptions {
        exclude: a.exclude.clone(),
        include_default_excluded: a.include_vendored,
        now,
        honor_suppressions: !a.no_suppressions,
        syntax_analysis: !a.no_syntax,
        ..Default::default()
    };
    let result = scan(&a.path, &opts)?;
    let subject = std::fs::canonicalize(&a.path)
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| a.path.display().to_string());
    let assessed = assess_all(result.findings, &policy);
    let policy_source = policy_path.map(|p| p.display().to_string());
    let report = Report::new(
        subject,
        now.format(&Rfc3339)?,
        &policy,
        policy_source,
        assessed,
        serde_json::to_value(&result.stats)?,
        result.warnings,
    );
    emit(&report, &a.out, reproducible)
}
