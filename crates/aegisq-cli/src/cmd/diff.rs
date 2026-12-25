//! `aegisq diff`: compare two AegisQ JSON reports or CycloneDX CBOMs.

use super::{check_coverage, parse_priority, parse_snapshot, read_capped, shown_path, write_out, MAX_REPORT_BYTES};
use aegisq_policy::evidence::{Claims, OriginClaim};
use aegisq_report::diff::{self, InputFormat, Snapshot};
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
    /// or if the later scan was incomplete or covered less than the earlier one (see --allow-incomplete).
    #[arg(long)]
    fail_on_new: Option<String>,
    /// With --fail-on-new, do not fail because the later scan was incomplete or had a smaller scope (a
    /// new --exclude, for example): for advisory runs. The output still says that its evidence is
    /// inconclusive.
    #[arg(long, requires = "fail_on_new")]
    allow_incomplete: bool,
    /// Accepted for symmetry with `scan --reproducible`. Diff output holds no
    /// clock or random values, so it is always byte-identical for the same
    /// two reports.
    #[arg(long)]
    reproducible: bool,
    /// Refuse (exit 2) unless both inputs carry a valid SSHSIG signature at <input>.sig from an
    /// --allowed-signers key of the --signer, the later input declares a later time than the earlier
    /// one, and both declare the same subject (experimental, UNREVIEWED). This does not show that the
    /// later input is the latest report, or the earlier one the right baseline: see --before-sha256,
    /// --after-sha256 and --after-not-before.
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
    /// With --require-signed: the SHA-256 of the earlier input, from a source you trust (such as the
    /// record of the last accepted scan). Any other report is refused.
    #[cfg(feature = "experimental-signing")]
    #[arg(long, value_name = "HEX", requires = "require_signed")]
    before_sha256: Option<String>,
    /// With --require-signed: the SHA-256 of the later input, from a source you trust (such as the job
    /// that wrote it). Any other report is refused.
    #[cfg(feature = "experimental-signing")]
    #[arg(long, value_name = "HEX", requires = "require_signed")]
    after_sha256: Option<String>,
    /// With --require-signed: refuse a later input that declares an earlier time than this one, in RFC 3339
    /// form (such as the start of the pipeline).
    #[cfg(feature = "experimental-signing")]
    #[arg(long, value_name = "TIME", requires = "require_signed")]
    after_not_before: Option<String>,
    /// With --require-signed: the subject both inputs must declare, as given to `scan --subject`.
    #[cfg(feature = "experimental-signing")]
    #[arg(long, value_name = "NAME", requires = "require_signed", conflicts_with = "allow_subject_change")]
    subject: Option<String>,
    /// With --require-signed, compare inputs whose times do not show which is later: equal ones, such as
    /// those of two --reproducible reports, or none. Prints a warning. Inputs in the wrong order are
    /// always refused.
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
    #[cfg(feature = "experimental-signing")]
    let expected = super::attest::Expected {
        before_sha256: a.before_sha256.as_deref(),
        after_sha256: a.after_sha256.as_deref(),
        after_not_before: a.after_not_before.as_deref(),
        subject: a.subject.as_deref(),
        unordered: a.allow_unordered,
        subject_change: a.allow_subject_change,
    };
    #[cfg(feature = "experimental-signing")]
    super::attest::check_expected(&expected)?;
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
    let mut before = read_input(&a.before, before_bytes, "earlier")?;
    let mut after = read_input(&a.after, after_bytes, "later")?;
    #[cfg(feature = "experimental-signing")]
    let mut signed = match &signed {
        Some(signed) => Some(super::attest::check_signed_pair(signed, &before, &after, &expected)?),
        None => None,
    };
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
    #[cfg_attr(not(feature = "experimental-signing"), expect(unused_mut))]
    let mut d = diff::diff(&before, &after, a.include_unchanged);
    #[cfg(feature = "experimental-signing")]
    {
        if let Some(pair) = signed.as_mut().filter(|_| a.allow_incomplete && d.is_inconclusive()) {
            pair.exceptions.push("--allow-incomplete: the later scan was incomplete or had a smaller scope".into());
        }
        d.signed = signed;
    }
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
        // The same rule for a complete scan of less than before: what was
        // left out is no evidence either (U78b-4).
        if !d.scope_reduced.is_empty() {
            eprintln!("aegisq: {input} covers less than the earlier one, the evidence is inconclusive: {}", d.scope_reduced.join("; "));
            if !a.allow_incomplete {
                eprintln!("aegisq: --fail-on-new also fails on a smaller scope; --allow-incomplete turns that off for advisory runs");
                return Ok(ExitCode::from(1));
            }
            eprintln!("aegisq: --allow-incomplete: not failed although the scope is smaller; this is not a security pass");
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Parse an input that was read already, and note where it contradicts
/// itself: findings may have been taken out of it after the scan (U78b-10).
/// The bytes are not kept: they can be as large as what was made of them.
fn read_input(path: &std::path::Path, bytes: Vec<u8>, which: &str) -> Result<Snapshot> {
    let mut snapshot = parse_snapshot(path, &bytes)?;
    let claims = Claims::read(&bytes, snapshot.findings.len());
    let origin = (claims.origin == OriginClaim::Unknown)
        .then(|| "the report names an origin of its aegisq.toml that this AegisQ does not know".to_string());
    snapshot.notes.extend(claims.contradictions.into_iter().chain(origin).map(|c| format!("The {which} input: {c}.")));
    Ok(snapshot)
}
