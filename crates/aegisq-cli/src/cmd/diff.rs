//! `aegisq diff`: compare two AegisQ JSON reports or CycloneDX CBOMs.

use super::{check_coverage, parse_priority, parse_snapshot, read_capped, shown_path, write_out, MAX_REPORT_BYTES};
use aegisq_report::diff::{self, InputFormat};
use anyhow::Result;
use clap::ValueEnum;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Clone, Copy, ValueEnum)]
pub enum DiffFormat {
    Text,
    Json,
    Markdown,
}

#[derive(clap::Args)]
pub struct DiffArgs {
    /// Earlier AegisQ JSON report or CycloneDX 1.6 CBOM.
    before: PathBuf,
    /// Later AegisQ JSON report or CycloneDX 1.6 CBOM.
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
    /// Exit with status 1 if any new, worsened or unsuppressed finding is at or above this priority,
    /// or if the later scan was incomplete (see --allow-incomplete).
    #[arg(long)]
    fail_on_new: Option<String>,
    /// With --fail-on-new, do not fail because the later scan was incomplete: for advisory runs. The
    /// output still says that its evidence is inconclusive.
    #[arg(long, requires = "fail_on_new")]
    allow_incomplete: bool,
    /// Accepted for symmetry with `scan --reproducible`. Diff output holds no
    /// clock or random values, so it is always byte-identical for the same
    /// two reports.
    #[arg(long)]
    reproducible: bool,
    /// Refuse (exit 2) unless both inputs carry a valid SSHSIG signature at <input>.sig from an
    /// --allowed-signers key of the --signer, the later input declares a later time than the earlier
    /// one, and both declare the same subject (experimental, UNREVIEWED).
    #[cfg(feature = "experimental-signing")]
    #[arg(long, requires = "allowed_signers")]
    require_signed: bool,
    /// OpenSSH allowed-signers file for --require-signed.
    #[cfg(feature = "experimental-signing")]
    #[arg(long, requires = "require_signed")]
    allowed_signers: Option<PathBuf>,
    /// With --require-signed: the principal who must have signed both inputs, exactly as the
    /// allowed-signers file lists it.
    #[cfg(feature = "experimental-signing")]
    #[arg(long, value_name = "PRINCIPAL", requires = "require_signed", conflicts_with_all = ["before_signer", "after_signer"])]
    signer: Option<String>,
    /// With --require-signed, in place of --signer: the principal who must have signed the earlier input.
    #[cfg(feature = "experimental-signing")]
    #[arg(long, value_name = "PRINCIPAL", requires_all = ["require_signed", "after_signer"])]
    before_signer: Option<String>,
    /// With --require-signed, in place of --signer: the principal who must have signed the later input.
    #[cfg(feature = "experimental-signing")]
    #[arg(long, value_name = "PRINCIPAL", requires_all = ["require_signed", "before_signer"])]
    after_signer: Option<String>,
    /// With --require-signed, compare inputs that do not declare a later time for the later one, such as
    /// two --reproducible reports. Prints a warning.
    #[cfg(feature = "experimental-signing")]
    #[arg(long, requires = "require_signed")]
    allow_unordered: bool,
    /// With --require-signed, compare inputs that declare different subjects, or none. Prints a warning.
    #[cfg(feature = "experimental-signing")]
    #[arg(long, requires = "require_signed")]
    allow_subject_change: bool,
}

pub fn run(a: DiffArgs) -> Result<ExitCode> {
    // Nothing to fix for --reproducible: see its help text.
    let _ = a.reproducible;
    let fail_on = a.fail_on_new.as_deref().map(parse_priority).transpose()?;
    // Each input is read once; with --require-signed the signature is checked
    // over the same bytes that are then compared.
    let before_bytes = read_capped(&a.before, MAX_REPORT_BYTES)?;
    let after_bytes = read_capped(&a.after, MAX_REPORT_BYTES)?;
    #[cfg(feature = "experimental-signing")]
    let signed = match &a.allowed_signers {
        Some(file) if a.require_signed => {
            let names = [&a.signer, &a.before_signer, &a.after_signer].map(Option::as_deref);
            let check = super::attest::SignedDiff::new(file, names[0], names[1], names[2])?;
            Some(check.signatures((&a.before, &before_bytes), (&a.after, &after_bytes))?)
        }
        _ => None,
    };
    let mut before = parse_snapshot(&a.before, &before_bytes)?;
    let mut after = parse_snapshot(&a.after, &after_bytes)?;
    #[cfg(feature = "experimental-signing")]
    if let Some(signed) = &signed {
        let allow = super::attest::AllowPair { unordered: a.allow_unordered, subject_change: a.allow_subject_change };
        super::attest::check_signed_pair(signed, &before, &after, allow)?;
    }
    // The AI comparison (PLAN_2.0 W1-08b) is experimental: without the
    // feature, `ai_assets` are ignored and the output is as in 1.0.
    if !cfg!(feature = "experimental-ai") {
        before.ai_assets = None;
        after.ai_assets = None;
    }
    for (path, snap) in [(&a.before, &before), (&a.after, &after)] {
        if let Some(ai) = &snap.ai_assets {
            ai.check().map_err(|e| anyhow::anyhow!("{} cannot be read: {e}", shown_path(path)))?;
        }
    }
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
        let input = format!("the later {}", if after.format == InputFormat::Cbom { "CBOM" } else { "report" });
        if !check_coverage(&input, after.coverage.as_ref(), a.allow_incomplete, "--fail-on-new") {
            return Ok(ExitCode::from(1));
        }
    }
    Ok(ExitCode::SUCCESS)
}
