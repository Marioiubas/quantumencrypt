//! `aegisq`: command-line interface.
//!
//! This file holds only the top-level clap command enum and the dispatch to
//! `cmd/`, where each subcommand keeps its arguments and its `run` function.

#![forbid(unsafe_code)]

/// `eprintln!` for the whole crate: a message can quote a file name, a server
/// or a line of an input file, and nothing in it may reach the terminal as an
/// escape sequence or as a known kind of token.
macro_rules! eprintln {
    ($($arg:tt)*) => { $crate::cmd::to_stderr(&$crate::cmd::terminal_message(&format!($($arg)*))) };
}

/// `print!` and `println!` for the whole crate: those of the standard library
/// panic when standard output cannot be written (a full disk, a closed pipe),
/// which ends in exit status 101. These end in 2, as every other error.
macro_rules! print {
    ($($arg:tt)*) => { $crate::cmd::to_stdout(&format!($($arg)*)) };
}
macro_rules! println {
    ($($arg:tt)*) => { $crate::cmd::to_stdout(&(format!($($arg)*) + "\n")) };
}

mod cmd;

use clap::{Parser, Subcommand};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "aegisq",
    version,
    about = "AegisQ: cryptographic inventory and post-quantum migration analysis",
    after_help = cmd::generate::exit_status_help()
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan a directory or file and report its cryptography.
    Scan(Box<cmd::scan::ScanArgs>),
    /// Probe allow-listed TLS and SSH endpoints for the key exchange they actually negotiate.
    #[cfg(feature = "probe")]
    Probe(Box<cmd::probe::ProbeArgs>),
    /// Check post-quantum cryptography providers against NIST test vectors.
    #[cfg(feature = "bench")]
    Bench {
        #[command(subcommand)]
        command: cmd::bench::BenchCommand,
    },
    /// Compare two AegisQ JSON reports (from `scan --json`) to track migration progress.
    Diff(cmd::diff::DiffArgs),
    /// Check AegisQ JSON reports against declarative policy rules (policy as code).
    Policy {
        #[command(subcommand)]
        command: cmd::policy::PolicyCommand,
    },
    /// Classify algorithm, cipher-suite, group or OID names.
    Classify(cmd::classify::ClassifyArgs),
    /// Evaluate Mosca's inequality for given lifetimes.
    Mosca(cmd::mosca::MoscaArgs),
    /// Write an in-toto statement over a report, for signing outside AegisQ (experimental, UNREVIEWED).
    #[cfg(feature = "experimental-signing")]
    Attest(cmd::attest::AttestArgs),
    /// Verify an SSHSIG signature over a report against allowed signers (experimental, UNREVIEWED).
    #[cfg(feature = "experimental-signing")]
    Verify(cmd::attest::VerifyArgs),
    /// Parse source files for `scan`, which starts this itself (outside the stability contract).
    #[cfg(feature = "ast")]
    #[command(hide = true)]
    ParserProcess,
    /// Generate shell completions and man pages (for packagers; outside the stability contract).
    #[command(hide = true)]
    Generate {
        #[command(subcommand)]
        command: cmd::generate::GenerateCommand,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let r = match cli.command {
        Command::Scan(a) => cmd::scan::run(*a),
        #[cfg(feature = "probe")]
        Command::Probe(a) => cmd::probe::run(*a),
        #[cfg(feature = "bench")]
        Command::Bench { command } => cmd::bench::run(command),
        Command::Diff(a) => cmd::diff::run(a),
        Command::Policy { command } => cmd::policy::run(command),
        Command::Classify(a) => cmd::classify::run(a),
        Command::Mosca(a) => cmd::mosca::run(a),
        #[cfg(feature = "experimental-signing")]
        Command::Attest(a) => cmd::attest::run_attest(a),
        #[cfg(feature = "experimental-signing")]
        Command::Verify(a) => cmd::attest::run_verify(a),
        #[cfg(feature = "ast")]
        Command::ParserProcess => cmd::scan::parser_process(),
        Command::Generate { command } => cmd::generate::run(command),
    };
    match r {
        Ok(code) => code,
        Err(e) => {
            eprintln!("aegisq: {e:#}");
            ExitCode::from(2)
        }
    }
}
