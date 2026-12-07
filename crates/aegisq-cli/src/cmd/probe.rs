//! `aegisq probe`: allow-listed live TLS and SSH probing.

use super::{emit, now_utc, parse_priority, resolve_policy, OutputArgs, PolicyArgs};
use aegisq_policy::assess_all;
use aegisq_probe::allow::AllowList;
use aegisq_report::Report;
use anyhow::{bail, Result};
use std::path::PathBuf;
use std::process::ExitCode;
use time::format_description::well_known::Rfc3339;

#[derive(clap::Args)]
pub struct ProbeArgs {
    /// Allow-list of endpoints you are authorised to probe (TOML, `[[target]]` entries
    /// with host, port and protocol). Nothing outside it is ever contacted.
    #[arg(long, value_name = "FILE")]
    allow_list: PathBuf,
    /// Probe only these allow-listed endpoints (`tls://host:port`, `ssh://host:port`
    /// or `host:port`). Default: every entry.
    targets: Vec<String>,
    /// Connect, read and write timeout per connection, in seconds (1 to 60).
    #[arg(long, default_value_t = 5)]
    timeout: u64,
    #[command(flatten)]
    out: OutputArgs,
    #[command(flatten)]
    policy: PolicyArgs,
}

pub fn run(a: ProbeArgs) -> Result<ExitCode> {
    parse_priority(&a.out.min_priority)?;
    a.out.fail_on.as_deref().map(parse_priority).transpose()?;
    if !(1..=60).contains(&a.timeout) {
        bail!("--timeout must be between 1 and 60 seconds");
    }
    let (policy, policy_path) = resolve_policy(&a.policy, None)?;
    let list = AllowList::from_file(&a.allow_list)?;
    let targets = list.select(&a.targets)?;
    eprintln!("aegisq: probing {} allow-listed endpoint(s) from {}", targets.len(), a.allow_list.display());

    let now = now_utc();
    let opts = aegisq_probe::ProbeOptions { timeout: std::time::Duration::from_secs(a.timeout), now };
    let result = aegisq_probe::probe(&targets, &opts);
    for w in &result.warnings {
        eprintln!("aegisq: warning: {w}");
    }
    let subject = a.allow_list.file_stem().map(|n| format!("live probe ({})", n.to_string_lossy())).unwrap_or_else(|| "live probe".into());
    let assessed = assess_all(result.findings, &policy);
    let mut report = Report::new(
        subject,
        now.format(&Rfc3339)?,
        &policy,
        policy_path.map(|p| p.display().to_string()),
        assessed,
        serde_json::to_value(&result.stats)?,
        result.warnings,
    );
    report.live_probe = true;
    emit(&report, &a.out, false)
}
