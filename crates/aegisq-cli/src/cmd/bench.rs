//! `aegisq bench`: known-answer tests (`kat`) and, once implemented, size
//! measurements (`sizes`).
//!
//! `bench sizes` and `bench kat --provider-cmd` are placeholders, hidden from
//! `--help`, that refuse with a usage error (exit 2) until the size
//! measurements and the out-of-process provider protocol are implemented.

use super::write_out;
use aegisq_bench::providers;
use anyhow::{bail, Context, Result};
use clap::{Subcommand, ValueEnum};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Subcommand)]
pub enum BenchCommand {
    /// Run NIST ACVP known-answer tests (ML-KEM, ML-DSA, SLH-DSA) against the built-in providers.
    Kat(KatArgs),
    /// Report the key, ciphertext and signature sizes and the TLS handshake
    /// bytes of post-quantum parameter sets (not implemented yet).
    #[command(hide = true)]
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
    /// `internalProjection.json` content, as `scripts/acvp_vectors.py fetch` saves them).
    /// Default: the trimmed subset embedded in the binary.
    #[arg(long, value_name = "DIR")]
    vectors: Option<PathBuf>,
    /// Test only this provider (repeatable): aws-lc-rs, rustcrypto. Default: all.
    #[arg(long = "provider", value_name = "NAME")]
    providers: Vec<String>,
    /// Also test an out-of-process provider: this program, speaking the
    /// AegisQ provider protocol on its stdin and stdout (not implemented yet).
    #[arg(long, value_name = "PATH", hide = true)]
    provider_cmd: Option<PathBuf>,
    /// An argument for the --provider-cmd program (repeatable).
    #[arg(long = "provider-arg", value_name = "ARG", requires = "provider_cmd", allow_hyphen_values = true, hide = true)]
    provider_args: Vec<String>,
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
    // Refuse before loading vectors or starting anything. The program and
    // its arguments are read once the provider protocol exists.
    if a.provider_cmd.is_some() {
        let _ = &a.provider_args;
        bail!("--provider-cmd is not available in this build yet: out-of-process providers are not implemented");
    }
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
        BenchFormat::Text => aegisq_bench::text::render(&report),
        BenchFormat::Json => report.to_json(),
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

fn run_sizes(a: SizesArgs) -> Result<ExitCode> {
    // The flags are parsed (so the interface is fixed) but read only once
    // the measurements exist.
    let _ = (a.format, &a.output);
    bail!("aegisq bench sizes is not available in this build yet: size measurements are not implemented")
}
