//! `aegisq`: command-line interface.

#![forbid(unsafe_code)]

use aegisq_discovery::{scan, ScanOptions};
use aegisq_policy::mosca::{self, MoscaInputs};
use aegisq_policy::{assess_all, Policy, Priority};
use aegisq_report::{cbom, diff, markdown, sarif, text, Report};
use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

#[derive(Parser)]
#[command(name = "aegisq", version, about = "AegisQ: cryptographic inventory and post-quantum migration analysis")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
    Cbom,
    Sarif,
    Markdown,
}

#[derive(Subcommand)]
enum Command {
    /// Scan a directory or file and report its cryptography.
    Scan(Box<ScanArgs>),
    /// Probe allow-listed TLS and SSH endpoints for the key exchange they actually negotiate.
    #[cfg(feature = "probe")]
    Probe(Box<ProbeArgs>),
    /// Check post-quantum cryptography providers against NIST test vectors.
    #[cfg(feature = "bench")]
    Bench {
        #[command(subcommand)]
        command: BenchCommand,
    },
    /// Compare two AegisQ JSON reports (from `scan --json`) to track migration progress.
    Diff(DiffArgs),
    /// Classify algorithm, cipher-suite, group or OID names.
    Classify {
        /// Names such as RSA-2048, SHA256withECDSA, X25519MLKEM768, ecdh-sha2-nistp256, 1.3.101.112.
        names: Vec<String>,
    },
    /// Evaluate Mosca's inequality for given lifetimes.
    Mosca {
        /// X: years the data must stay confidential.
        #[arg(long, short = 'x')]
        data_lifetime: f64,
        /// Y: years the migration will take.
        #[arg(long, short = 'y')]
        migration_years: f64,
        /// Policy file providing the CRQC arrival curve.
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

#[derive(clap::Args)]
struct ScanArgs {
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

#[cfg(feature = "probe")]
#[derive(clap::Args)]
struct ProbeArgs {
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

#[cfg(feature = "bench")]
#[derive(Subcommand)]
enum BenchCommand {
    /// Run NIST ACVP known-answer tests (ML-KEM, ML-DSA) against the built-in providers.
    Kat(KatArgs),
}

#[cfg(feature = "bench")]
#[derive(Clone, Copy, ValueEnum)]
enum KatFormat {
    Text,
    Json,
}

#[cfg(feature = "bench")]
#[derive(clap::Args)]
struct KatArgs {
    /// Directory of full ACVP vector sets (`<set>.json` files holding
    /// `internalProjection.json` content, as `scripts/acvp_vectors.py fetch` saves them).
    /// Default: the trimmed subset embedded in the binary.
    #[arg(long, value_name = "DIR")]
    vectors: Option<PathBuf>,
    /// Test only this provider (repeatable): aws-lc-rs, rustcrypto. Default: all.
    #[arg(long = "provider", value_name = "NAME")]
    providers: Vec<String>,
    /// Output format.
    #[arg(long, short, value_enum, default_value = "text")]
    format: KatFormat,
    /// Write the report to this file instead of stdout.
    #[arg(long, short)]
    output: Option<PathBuf>,
}

/// Report formats, destinations and the CI gate.
#[derive(clap::Args)]
struct OutputArgs {
    /// Output format for stdout (or --output).
    #[arg(long, short, value_enum, default_value = "text")]
    format: Format,
    /// Write the --format output to this file instead of stdout.
    #[arg(long, short)]
    output: Option<PathBuf>,
    /// Also write a CycloneDX 1.6 CBOM to this file.
    #[arg(long)]
    cbom: Option<PathBuf>,
    /// Also write SARIF 2.1.0 to this file.
    #[arg(long)]
    sarif: Option<PathBuf>,
    /// Also write a Markdown migration report to this file.
    #[arg(long)]
    markdown: Option<PathBuf>,
    /// Also write AegisQ JSON to this file.
    #[arg(long)]
    json: Option<PathBuf>,
    /// Hide findings below this priority in text output.
    #[arg(long, default_value = "low")]
    min_priority: String,
    /// Exit with status 1 if any finding is at or above this priority.
    #[arg(long)]
    fail_on: Option<String>,
}

/// Where the risk assumptions come from.
#[derive(clap::Args)]
struct PolicyArgs {
    /// Policy file. `scan` defaults to <path>/aegisq.toml when present.
    #[arg(long, short)]
    config: Option<PathBuf>,
    /// Override the default data confidentiality lifetime X (years).
    #[arg(long)]
    data_lifetime: Option<f64>,
    /// Override the default migration time Y (years).
    #[arg(long)]
    migration_years: Option<f64>,
}

#[derive(Clone, Copy, ValueEnum)]
enum DiffFormat {
    Text,
    Json,
    Markdown,
}

#[derive(clap::Args)]
struct DiffArgs {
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

fn parse_priority(s: &str) -> Result<Priority> {
    Priority::parse(s).with_context(|| format!("unknown priority '{s}' (critical, high, medium, low, info)"))
}

fn load_policy(explicit: Option<&Path>, root: &Path) -> Result<(Policy, Option<PathBuf>)> {
    if let Some(p) = explicit {
        return Ok((Policy::from_file(p)?, Some(p.to_path_buf())));
    }
    let candidate = if root.is_dir() { root.join("aegisq.toml") } else { root.with_file_name("aegisq.toml") };
    if candidate.is_file() {
        return Ok((Policy::from_file(&candidate)?, Some(candidate)));
    }
    Ok((Policy::default(), None))
}

/// Write an output file. Reports map an organisation's weaknesses, so on Unix
/// a new file is created owner-only (0600). A symbolic link at `path` is
/// never followed (O_NOFOLLOW), so a planted link cannot redirect a report or
/// overwrite its target. An existing regular file keeps its permissions.
fn write_out(path: &Path, content: &str) -> Result<()> {
    use std::io::Write;
    let is_link = || std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink());
    let refuse = || anyhow::anyhow!("refusing to write {}: it is a symbolic link", path.display());
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    // Without O_NOFOLLOW the check can only come first (best effort).
    #[cfg(not(unix))]
    if is_link() {
        return Err(refuse());
    }
    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(_) if is_link() => return Err(refuse()),
        Err(e) => return Err(e).with_context(|| format!("writing {}", path.display())),
    };
    file.write_all(content.as_bytes()).with_context(|| format!("writing {}", path.display()))
}

fn resolve_policy(p: &PolicyArgs, root: Option<&Path>) -> Result<(Policy, Option<PathBuf>)> {
    let (mut policy, policy_path) = match root {
        Some(root) => load_policy(p.config.as_deref(), root)?,
        None => match &p.config {
            Some(c) => (Policy::from_file(c)?, Some(c.clone())),
            None => (Policy::default(), None),
        },
    };
    if let Some(x) = p.data_lifetime {
        if !(0.0..=200.0).contains(&x) {
            bail!("--data-lifetime must be between 0 and 200");
        }
        policy.defaults.data_lifetime_years = x;
    }
    if let Some(y) = p.migration_years {
        if !(0.0..=200.0).contains(&y) {
            bail!("--migration-years must be between 0 and 200");
        }
        policy.defaults.migration_years = y;
    }
    Ok((policy, policy_path))
}

fn now_utc() -> OffsetDateTime {
    OffsetDateTime::now_utc().replace_nanosecond(0).expect("zero is a valid nanosecond")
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

/// Write the report in every requested format and apply the --fail-on gate.
/// With `reproducible`, the CBOM serial number is derived from its content
/// instead of being random.
fn emit(report: &Report, out: &OutputArgs, reproducible: bool) -> Result<ExitCode> {
    let min = parse_priority(&out.min_priority)?;
    let fail_on = out.fail_on.as_deref().map(parse_priority).transpose()?;
    let serial = uuid::Uuid::new_v4().to_string();
    let render = |f: Format| -> String {
        match f {
            Format::Text => text::to_text(report, min),
            Format::Json => report.to_json(),
            Format::Cbom if reproducible => serde_json::to_string_pretty(&cbom::to_cbom_reproducible(report)).unwrap(),
            Format::Cbom => serde_json::to_string_pretty(&cbom::to_cbom(report, &serial)).unwrap(),
            Format::Sarif => serde_json::to_string_pretty(&sarif::to_sarif(report)).unwrap(),
            Format::Markdown => markdown::to_markdown(report),
        }
    };

    let main = render(out.format);
    match &out.output {
        Some(p) => write_out(p, &main)?,
        None => print!("{main}"),
    }
    for (path, fmt) in
        [(&out.cbom, Format::Cbom), (&out.sarif, Format::Sarif), (&out.markdown, Format::Markdown), (&out.json, Format::Json)]
    {
        if let Some(p) = path {
            write_out(p, &render(fmt))?;
            eprintln!("wrote {}", p.display());
        }
    }

    if let Some(threshold) = fail_on {
        let hits = report.active().filter(|f| f.assessment.priority <= threshold).count();
        if hits > 0 {
            eprintln!("aegisq: {hits} finding(s) at or above '{}'", threshold.label());
            return Ok(ExitCode::from(1));
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_scan(a: ScanArgs) -> Result<ExitCode> {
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

#[cfg(feature = "probe")]
fn run_probe(a: ProbeArgs) -> Result<ExitCode> {
    use aegisq_probe::allow::AllowList;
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

fn read_snapshot(path: &Path) -> Result<diff::Snapshot> {
    let s = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    if s.contains("\"bomFormat\"") {
        bail!("{} is a CBOM; aegisq diff needs AegisQ JSON reports (aegisq scan --json FILE)", path.display());
    }
    diff::Snapshot::from_json(&s).with_context(|| format!("{} is not an AegisQ JSON report", path.display()))
}

#[cfg(feature = "bench")]
fn run_kat(a: KatArgs) -> Result<ExitCode> {
    use aegisq_bench::providers;
    let sets = match &a.vectors {
        Some(dir) => aegisq_bench::load_dir(dir).map_err(anyhow::Error::msg)?,
        None => aegisq_bench::embedded(),
    };
    let chosen = if a.providers.is_empty() {
        providers::all()
    } else {
        let known = || providers::all().iter().map(|p| p.name()).collect::<Vec<_>>().join(", ");
        a.providers
            .iter()
            .map(|n| providers::by_name(n).with_context(|| format!("unknown provider '{n}' (known: {})", known())))
            .collect::<Result<Vec<_>>>()?
    };
    let report = aegisq_bench::kat::run(&sets, &chosen);
    let body = match a.format {
        KatFormat::Text => aegisq_bench::text::render(&report),
        KatFormat::Json => report.to_json(),
    };
    match &a.output {
        Some(p) => write_out(p, &body)?,
        None => print!("{body}"),
    }
    let t = report.totals();
    if t.fail > 0 {
        eprintln!("aegisq: {} known-answer test(s) failed", t.fail);
        return Ok(ExitCode::from(1));
    }
    if t.pass == 0 {
        bail!("no known-answer test ran: every case was skipped");
    }
    Ok(ExitCode::SUCCESS)
}

fn run_diff(a: DiffArgs) -> Result<ExitCode> {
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

fn run_classify(names: Vec<String>) -> Result<ExitCode> {
    if names.is_empty() {
        bail!("give at least one name");
    }
    for n in names {
        let algos = if n.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) && n.contains('.') {
            aegisq_core::algorithm::from_oid(&n).unwrap_or_default()
        } else {
            aegisq_core::identify_all(&n)
        };
        if algos.is_empty() {
            println!("{n}: unrecognised");
            continue;
        }
        for a in algos {
            println!(
                "{n}: {} — {} [{}], classical {} bits, NIST PQ level {}",
                a.name,
                a.status.label(),
                a.primitive.as_cdx(),
                a.classical_bits.map(|b| b.to_string()).unwrap_or_else(|| "?".into()),
                a.nist_quantum_level
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_mosca(x: f64, y: f64, config: Option<PathBuf>) -> Result<ExitCode> {
    let policy = match config {
        Some(p) => Policy::from_file(&p)?,
        None => Policy::default(),
    };
    if !(0.0..=200.0).contains(&x) || !(0.0..=200.0).contains(&y) {
        bail!("lifetimes must be between 0 and 200 years");
    }
    let m = MoscaInputs { data_lifetime_years: x, migration_years: y, signature_validity_years: 0.0 };
    let c = mosca::confidentiality(&policy.cdf, &m);
    let auth = mosca::authentication(&policy.cdf, &m, None);
    println!("Mosca: X = {x} y (confidentiality), Y = {y} y (migration)");
    println!("  P(CRQC before X+Y = {:.1} y)  harvest-now-decrypt-later exposure: {:.1}%", c.horizon_years, c.probability * 100.0);
    println!("  P(CRQC before Y   = {:.1} y)  signature forgery before migration:   {:.1}%", auth.horizon_years, auth.probability * 100.0);
    println!("  Residual if migration were instant, F_Z(X):                     {:.1}%", policy.cdf.at(x) * 100.0);
    if policy.cdf_is_default {
        println!("  (CRQC arrival curve: illustrative default, not a forecast; pass --config to use your own)");
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let r = match cli.command {
        Command::Scan(a) => run_scan(*a),
        #[cfg(feature = "probe")]
        Command::Probe(a) => run_probe(*a),
        #[cfg(feature = "bench")]
        Command::Bench { command: BenchCommand::Kat(a) } => run_kat(a),
        Command::Diff(a) => run_diff(a),
        Command::Classify { names } => run_classify(names),
        Command::Mosca { data_lifetime, migration_years, config } => run_mosca(data_lifetime, migration_years, config),
    };
    match r {
        Ok(code) => code,
        Err(e) => {
            eprintln!("aegisq: {e:#}");
            ExitCode::from(2)
        }
    }
}
