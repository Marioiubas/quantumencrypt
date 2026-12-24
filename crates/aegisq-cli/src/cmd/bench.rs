//! `aegisq bench`: known-answer tests (`kat`) and size measurements
//! (`sizes`).
//!
//! `bench kat --provider-cmd` adds an out-of-process provider that speaks the
//! provider protocol (docs/PROVIDER_PROTOCOL.md).

use super::{shown_path, write_out};
use aegisq_bench::provider::Provider;
use aegisq_bench::providers::{self, external::External};
use anyhow::{bail, Context, Result};
use clap::{Subcommand, ValueEnum};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

#[derive(Subcommand)]
pub enum BenchCommand {
    /// Run NIST ACVP known-answer tests (ML-KEM, ML-DSA, SLH-DSA) against the built-in providers.
    Kat(KatArgs),
    /// Report the published key, ciphertext and signature sizes of ML-KEM,
    /// ML-DSA and SLH-DSA, check them against the providers' output, and
    /// count TLS 1.3 handshake bytes per key-exchange group (capacity-planning
    /// data, not a security property).
    Sizes(SizesArgs),
}

#[derive(Clone, Copy, ValueEnum)]
pub enum BenchFormat {
    Text,
    Json,
}

#[derive(clap::Args)]
pub struct KatArgs {
    /// Directory of full ACVP vector sets (`<set>.json` files holding
    /// `internalProjection.json` content, as `cargo xtask acvp-vectors fetch` saves them).
    /// Default: the trimmed subset embedded in the binary.
    #[arg(long, value_name = "DIR")]
    vectors: Option<PathBuf>,
    /// Test only this built-in provider (repeatable): aws-lc-rs, rustcrypto. Default: all.
    #[arg(long = "provider", value_name = "NAME")]
    providers: Vec<String>,
    /// Also test an out-of-process provider: this program, speaking the
    /// AegisQ provider protocol (docs/PROVIDER_PROTOCOL.md) on its stdin and
    /// stdout. A crash, a timeout or a malformed answer fails the case.
    #[arg(long, value_name = "PATH")]
    provider_cmd: Option<PathBuf>,
    /// An argument for the --provider-cmd program (repeatable).
    #[arg(long = "provider-arg", value_name = "ARG", requires = "provider_cmd", allow_hyphen_values = true)]
    provider_args: Vec<String>,
    /// Seconds to wait for each answer from the --provider-cmd program.
    #[arg(long, value_name = "SECONDS", default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=3600), requires = "provider_cmd")]
    provider_timeout: u64,
    /// Output format.
    #[arg(long, short, value_enum, default_value = "text")]
    format: BenchFormat,
    /// Write the report to this file instead of stdout.
    #[arg(long, short)]
    output: Option<PathBuf>,
}

#[derive(clap::Args)]
pub struct SizesArgs {
    /// Output format.
    #[arg(long, short, value_enum, default_value = "text")]
    format: BenchFormat,
    /// Write the report to this file instead of stdout.
    #[arg(long, short)]
    output: Option<PathBuf>,
}

pub fn run(command: BenchCommand) -> Result<ExitCode> {
    match command {
        BenchCommand::Kat(a) => run_kat(a),
        BenchCommand::Sizes(a) => run_sizes(a),
    }
}

fn run_kat(a: KatArgs) -> Result<ExitCode> {
    let sets = match &a.vectors {
        Some(dir) => {
            let loaded = aegisq_bench::load_dir(dir).map_err(anyhow::Error::msg)?;
            if !loaded.manifest_checked {
                eprintln!(
                    "aegisq: warning: {} has no MANIFEST.json; the vector sets were not checked against listed SHA-256 digests",
                    shown_path(dir)
                );
            }
            // An emptied or damaged set looks like an unrelated file.
            for path in &loaded.left_out {
                eprintln!("aegisq: warning: {} is not an ACVP vector set and was left out", shown_path(path));
            }
            loaded.sets
        }
        None => aegisq_bench::embedded(),
    };
    // A set the harness cannot run is an error, not a run of skips (AQ-15).
    aegisq_bench::kat::check_runnable(&sets).map_err(anyhow::Error::msg)?;
    let builtin = if a.providers.is_empty() {
        providers::all()
    } else {
        let known = || providers::all().iter().map(|p| p.name()).collect::<Vec<_>>().join(", ");
        a.providers
            .iter()
            .map(|n| providers::by_name(n).with_context(|| format!("unknown provider '{n}' (known: {})", known())))
            .collect::<Result<Vec<_>>>()?
    };
    // Started last, so a usage error above never starts the program.
    let external = match &a.provider_cmd {
        Some(cmd) => Some(
            External::spawn(cmd, &a.provider_args, Duration::from_secs(a.provider_timeout))
                .with_context(|| format!("cannot start --provider-cmd {}", shown_path(cmd)))?,
        ),
        None => None,
    };
    let mut chosen: Vec<&dyn Provider> = builtin;
    if let Some(e) = &external {
        chosen.push(e);
    }
    let report = aegisq_bench::kat::run(&sets, &chosen);
    let body = match a.format {
        BenchFormat::Text => aegisq_bench::text::render(&report),
        BenchFormat::Json => report.to_json(),
    };
    match &a.output {
        Some(p) => write_out(p, &body)?,
        None => print!("{body}"),
    }
    if let Some(why) = external.as_ref().and_then(External::stopped) {
        eprintln!("aegisq: the --provider-cmd provider stopped: {why}");
    }
    let t = report.totals();
    if t.fail > 0 {
        eprintln!("aegisq: {} known-answer test(s) failed", t.fail);
        return Ok(ExitCode::from(1));
    }
    if t.pass == 0 {
        bail!("no known-answer test ran: every case was skipped");
    }
    // The passes of one provider say nothing about another. One that the
    // user asked for and that ran nothing was not tested, so the run is no
    // success; a built-in provider that is only there by default is named.
    let idle: Vec<&str> = report.idle_providers().collect();
    let (asked, default): (Vec<&str>, Vec<&str>) = idle.into_iter().partition(|n| {
        a.providers.iter().any(|p| p == n) || external.as_ref().is_some_and(|e| aegisq_bench::provider::Provider::name(e) == *n)
    });
    for name in default {
        eprintln!("aegisq: warning: no known-answer test ran for the provider {name}: every case was skipped");
    }
    // One that passes most of its cases can leave out just those it would
    // fail, such as the signatures that must be refused (U78b-10).
    for (name, skipped, ran) in report.partly_run_providers() {
        let named = a.providers.iter().any(|p| p == name) || external.as_ref().is_some_and(|e| Provider::name(e) == name);
        if named {
            eprintln!(
                "aegisq: warning: the provider {name} answered {skipped} of {} case(s) as unsupported; they were not tested",
                skipped + ran
            );
        }
    }
    if !asked.is_empty() {
        bail!("no known-answer test ran for the provider {}: every case was skipped", asked.join(", "));
    }
    Ok(ExitCode::SUCCESS)
}

fn run_sizes(a: SizesArgs) -> Result<ExitCode> {
    let report = aegisq_bench::measure::run();
    let body = match a.format {
        BenchFormat::Text => aegisq_bench::measure::render_text(&report),
        BenchFormat::Json => report.to_json(),
    };
    match &a.output {
        Some(p) => write_out(p, &body)?,
        None => print!("{body}"),
    }
    let t = report.totals();
    if t.fail > 0 {
        eprintln!("aegisq: {} size check(s) or handshake(s) failed", t.fail);
        return Ok(ExitCode::from(1));
    }
    Ok(ExitCode::SUCCESS)
}
