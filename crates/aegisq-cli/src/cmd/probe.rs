//! `aegisq probe`: allow-listed live TLS and SSH probing.

use super::{emit, now_utc, parse_priority, resolve_policy, OutputArgs, PolicyArgs};
use aegisq_policy::assess_all;
use aegisq_probe::allow::{AllowList, AllowListError};
use aegisq_probe::Contact;
use aegisq_report::Report;
use anyhow::{bail, Context, Result};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use time::format_description::well_known::Rfc3339;

#[derive(clap::Args)]
pub struct ProbeArgs {
    /// Allow-list of endpoints you are authorised to probe (TOML, `[[target]]` entries
    /// with host, port and protocol). Nothing outside it is ever contacted.
    #[arg(long, value_name = "FILE")]
    allow_list: PathBuf,
    /// Probe only these allow-listed endpoints (`tls://host:port`, `ssh://host:port`,
    /// `smtp-starttls://`, `ldap-starttls://`, `postgres-starttls://` or `host:port`).
    /// Default: every entry.
    targets: Vec<String>,
    /// Connect, read and write timeout per connection, in seconds (1 to 60). Each target's whole probe must finish within four of these.
    #[arg(long, default_value_t = 5)]
    timeout: u64,
    /// Append one JSON line per target to FILE (time, user, target, address
    /// contacted, outcome), including failures and refused requests. Opened
    /// before anything is contacted; see docs/ALLOWLIST.md.
    #[arg(long, value_name = "FILE")]
    audit_log: Option<PathBuf>,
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
    let mut audit = a.audit_log.as_deref().map(AuditLog::open).transpose()?;
    let targets = match list.select(&a.targets) {
        Ok(t) => t,
        Err(e) => {
            if let (Some(log), AllowListError::NotAllowed(_)) = (audit.as_mut(), &e) {
                for request in list.unlisted(&a.targets) {
                    log.record(&Contact::refused(&request)).context("writing the audit log")?;
                }
            }
            return Err(e.into());
        }
    };
    eprintln!("aegisq: probing {} allow-listed endpoint(s) from {}", targets.len(), a.allow_list.display());

    let now = now_utc();
    let opts = aegisq_probe::ProbeOptions { timeout: std::time::Duration::from_secs(a.timeout), now, ..Default::default() };
    let result = aegisq_probe::probe_with(&targets, &opts, &mut |c| match audit.as_mut() {
        Some(log) => log.record(c),
        None => Ok(()),
    })
    .context("writing the audit log; no further target was contacted")?;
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
    // `probe` reads only a file named with --config.
    report = report.with_policy_origin(aegisq_policy::PolicyOrigin::NamedFile);
    report.live_probe = true;
    emit(&report, &a.out, false)
}

/// The `--audit-log` file: append-only JSON lines (docs/ALLOWLIST.md, "Audit
/// log"). Opened in append mode, created owner-only (0600) on Unix, and never
/// through a symbolic link, like report files (THREAT_MODEL T20).
struct AuditLog {
    file: std::fs::File,
    user: Option<String>,
}

impl AuditLog {
    fn open(path: &Path) -> Result<Self> {
        let is_link = || std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink());
        let refuse = || anyhow::anyhow!("refusing to write the audit log {}: it is a symbolic link", path.display());
        let mut opts = std::fs::OpenOptions::new();
        opts.append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        #[cfg(not(unix))]
        if is_link() {
            return Err(refuse());
        }
        let file = match opts.open(path) {
            Ok(f) => f,
            Err(_) if is_link() => return Err(refuse()),
            Err(e) => return Err(e).with_context(|| format!("opening the audit log {}", path.display())),
        };
        // Reported by the environment, not authenticated.
        let user = std::env::var("USER")
            .or_else(|_| std::env::var("USERNAME"))
            .ok()
            .map(|u| u.chars().filter(|c| !c.is_control()).take(64).collect::<String>())
            .filter(|u| !u.is_empty());
        Ok(AuditLog { file, user })
    }

    /// Append one line for `c`, stamped with the real time (also under
    /// SOURCE_DATE_EPOCH: the log records when contact happened).
    fn record(&mut self, c: &Contact) -> std::io::Result<()> {
        let mut v = serde_json::to_value(c).map_err(std::io::Error::other)?;
        let now = time::OffsetDateTime::now_utc().replace_nanosecond(0).map_err(std::io::Error::other)?;
        let ts = now.format(&Rfc3339).map_err(std::io::Error::other)?;
        if let Some(o) = v.as_object_mut() {
            o.insert("timestamp".into(), ts.into());
            o.insert("user".into(), self.user.clone().into());
        }
        let mut line = serde_json::to_string(&v).map_err(std::io::Error::other)?;
        line.push('\n');
        self.file.write_all(line.as_bytes())?;
        self.file.flush()
    }
}
