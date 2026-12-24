//! `aegisq attest` and `aegisq verify` (feature `experimental-signing`, off
//! by default, outside the stability contract, UNREVIEWED), and the check
//! behind `diff --require-signed`.
//!
//! AegisQ never signs and never holds a signing key: `attest` writes a
//! statement for an external signer, and `verify` checks a signature made
//! elsewhere (docs/design/signing.md).

use super::{read_capped, shown_path, write_out, MAX_REPORT_BYTES};
use aegisq_core::untrusted::safe_text;
use aegisq_report::attest::{self, AllowedSigners, Verified, UNREVIEWED};
use aegisq_report::diff::Snapshot;
use anyhow::{bail, Context, Result};
use clap::ValueEnum;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

#[derive(Clone, Copy, ValueEnum)]
pub enum AttestFormat {
    Statement,
    Dsse,
    Predicate,
}

#[derive(clap::Args)]
pub struct AttestArgs {
    /// Report to attest (any AegisQ output). The statement names the SHA-256 of its exact bytes.
    report: PathBuf,
    /// What to write: an in-toto Statement v1, the statement as the payload of an unsigned DSSE
    /// envelope, or the predicate alone (for `cosign attest-blob --predicate`).
    #[arg(long, short, value_enum, default_value = "statement")]
    format: AttestFormat,
    /// Write to this file instead of stdout.
    #[arg(long, short)]
    output: Option<PathBuf>,
    /// Policy file the report was written or checked with; the statement records its SHA-256.
    #[arg(long)]
    policy: Option<PathBuf>,
    /// Record that the report was written with --reproducible (declared by you, not checked).
    #[arg(long)]
    reproducible: bool,
}

#[derive(clap::Args)]
pub struct VerifyArgs {
    /// Report whose signature to check.
    report: PathBuf,
    /// SSHSIG signature file (`ssh-keygen -Y sign -n aegisq-report`). Default: <report>.sig, or <statement>.sig with --statement.
    #[arg(long)]
    sig: Option<PathBuf>,
    /// OpenSSH allowed-signers file of the keys that may sign reports.
    #[arg(long)]
    allowed_signers: PathBuf,
    /// Principal whose signature to accept, exactly as the allowed-signers file lists it for the signing key.
    #[arg(long, value_name = "PRINCIPAL")]
    signer: String,
    /// In-toto statement from `aegisq attest`: the signature is over the statement, which must name the report's SHA-256. A DSSE envelope is refused.
    #[arg(long)]
    statement: Option<PathBuf>,
}

/// `<path>.sig`, where `ssh-keygen -Y sign` writes a signature.
fn sig_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".sig");
    PathBuf::from(s)
}

fn file_name(path: &Path) -> Result<String> {
    let name = path.file_name().with_context(|| format!("{} has no file name", shown_path(path)))?;
    match name.to_str() {
        Some(n) => Ok(n.to_string()),
        None => bail!("{} has a file name that is not UTF-8", shown_path(path)),
    }
}

pub fn run_attest(a: AttestArgs) -> Result<ExitCode> {
    let name = file_name(&a.report)?;
    let report = read_capped(&a.report, MAX_REPORT_BYTES)?;
    refuse_key(&a.report, &report)?;
    let policy_sha256 = match &a.policy {
        Some(p) => {
            let bytes = read_capped(p, attest::MAX_POLICY_BYTES)?;
            refuse_key(p, &bytes)?;
            Some(attest::sha256_hex(&bytes))
        }
        None => None,
    };
    let statement = attest::statement(&name, &report, policy_sha256, a.reproducible);
    let out = match a.format {
        AttestFormat::Statement => statement.to_json(),
        AttestFormat::Dsse => attest::dsse_envelope(&statement.to_json()),
        AttestFormat::Predicate => statement.predicate.to_json(),
    };
    match &a.output {
        Some(p) => write_out(p, &out)?,
        None => print!("{out}"),
    }
    eprintln!("{UNREVIEWED}");
    Ok(ExitCode::SUCCESS)
}

fn load_signers(path: &Path) -> Result<AllowedSigners> {
    let bytes = read_capped(path, attest::MAX_ALLOWED_SIGNERS_BYTES)?;
    let signers = AllowedSigners::parse(&bytes).map_err(|e| anyhow::anyhow!("{}: {e}", shown_path(path)))?;
    if signers.skipped_key_types > 0 {
        eprintln!(
            "aegisq: {}: {} entr{} with key types other than Ed25519 and ECDSA P-256 ignored",
            shown_path(path),
            signers.skipped_key_types,
            if signers.skipped_key_types == 1 { "y" } else { "ies" }
        );
    }
    Ok(signers)
}

/// Read a signature file. An oversized file cannot hold an SSHSIG, so it is
/// a verification failure (`Ok(Err)`), not a usage error; a missing or
/// unreadable one, or a private key, is a usage error.
fn read_sig(path: &Path) -> Result<std::result::Result<Vec<u8>, String>> {
    use std::io::Read;
    let file = std::fs::File::open(path).with_context(|| format!("reading {}", shown_path(path)))?;
    let mut bytes = Vec::new();
    file.take(attest::MAX_SIGNATURE_BYTES + 1).read_to_end(&mut bytes).with_context(|| format!("reading {}", shown_path(path)))?;
    attest::refuse_private_key(&shown_path(path), &bytes).map_err(anyhow::Error::msg)?;
    if bytes.len() as u64 > attest::MAX_SIGNATURE_BYTES {
        return Ok(Err(format!(
            "{} is larger than {} bytes, so it is not an SSH signature",
            shown_path(path),
            attest::MAX_SIGNATURE_BYTES
        )));
    }
    Ok(Ok(bytes))
}

/// Refuse a report, statement or policy file that is a private key: a usage
/// error, whatever else is wrong.
fn refuse_key(path: &Path, bytes: &[u8]) -> Result<()> {
    attest::refuse_private_key_file(&shown_path(path), bytes).map_err(anyhow::Error::msg)
}

/// Check the value of `flag`, which names a signer. The value is not
/// repeated: it may be a secret pasted by mistake.
fn check_signer(flag: &str, signer: &str) -> Result<()> {
    attest::check_principal(signer).map_err(|why| anyhow::anyhow!("{flag} is not one exact principal: {why}"))
}

pub fn run_verify(a: VerifyArgs) -> Result<ExitCode> {
    println!("{UNREVIEWED}");
    check_signer("--signer", &a.signer)?;
    let signers = load_signers(&a.allowed_signers)?;
    let report = read_capped(&a.report, MAX_REPORT_BYTES)?;
    refuse_key(&a.report, &report)?;
    let digest = attest::sha256_hex(&report);
    let (signed_path, statement) = match &a.statement {
        Some(s) => {
            let bytes = read_capped(s, attest::MAX_STATEMENT_BYTES)?;
            refuse_key(s, &bytes)?;
            (s, Some(bytes))
        }
        None => (&a.report, None),
    };
    let sig_file = a.sig.clone().unwrap_or_else(|| sig_path(signed_path));
    let sig = read_sig(&sig_file)?;
    // The signature first: an unsigned statement is not parsed. Both checks
    // read the same buffer.
    let outcome = sig.and_then(|sig| {
        let v = attest::verify_sshsig(statement.as_deref().unwrap_or(&report), &sig, &signers, &a.signer)?;
        let subject = statement.as_deref().map(|s| attest::check_statement(s, &report, &digest)).transpose()?;
        Ok((v, subject))
    });
    // Names of files and subjects come last on a line: they are the only
    // text here that somebody else chose.
    match outcome {
        Ok((v, subject)) => {
            let report = shown_path(&a.report);
            match (&a.statement, subject) {
                (Some(s), Some(subject)) => println!(
                    "verified: sha256 {digest}, by a statement {v}: {report}, in {} as '{}'",
                    shown_path(s),
                    safe_text(&subject, attest::MAX_SHOWN_NAME)
                ),
                _ => println!("verified: sha256 {digest}, {v}: {report}"),
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(why) => {
            eprintln!("aegisq: verification failed: {why}: {}", shown_path(&a.report));
            Ok(ExitCode::from(1))
        }
    }
}

/// The checks of `diff --require-signed`: who must have signed each input,
/// and how the two must relate. A signature says who vouched for a report,
/// not that the report is the one a gate should compare, so an old report,
/// the two in the wrong order, or one of another system would pass on their
/// signatures alone.
pub struct SignedDiff<'a> {
    signers: AllowedSigners,
    before: &'a str,
    after: &'a str,
}

impl<'a> SignedDiff<'a> {
    /// `signer` for both inputs, or one for each. Labelled UNREVIEWED.
    pub fn new(allowed_signers: &Path, signer: Option<&'a str>, before: Option<&'a str>, after: Option<&'a str>) -> Result<Self> {
        eprintln!("{UNREVIEWED}");
        let (before, after) = match (signer, before, after) {
            (Some(s), None, None) => (s, s),
            (None, Some(b), Some(a)) => (b, a),
            _ => bail!("--require-signed needs --signer, or both --before-signer and --after-signer: whose signatures to accept"),
        };
        check_signer(if signer.is_some() { "--signer" } else { "--before-signer" }, before)?;
        check_signer("--after-signer", after)?;
        Ok(SignedDiff { signers: load_signers(allowed_signers)?, before, after })
    }

    /// `bytes` (already read from `path`, and the same bytes that will be
    /// compared) must carry a valid signature at `<path>.sig` by `signer`.
    /// Any failure is an error, so the diff exits 2.
    fn check(&self, path: &Path, bytes: &[u8], signer: &str) -> Result<Verified> {
        refuse_key(path, bytes)?;
        let sig_file = sig_path(path);
        if !sig_file.exists() {
            bail!("{} is unsigned: {} does not exist (--require-signed)", shown_path(path), shown_path(&sig_file));
        }
        read_sig(&sig_file)?
            .and_then(|sig| attest::verify_sshsig(bytes, &sig, &self.signers, signer))
            .map_err(|why| anyhow::anyhow!("no valid signature (--require-signed): {why}: {}", shown_path(path)))
    }

    /// Check the signature of each input; nothing is parsed before.
    pub fn signatures(&self, before: (&Path, &[u8]), after: (&Path, &[u8])) -> Result<[Verified; 2]> {
        Ok([self.check(before.0, before.1, self.before)?, self.check(after.0, after.1, self.after)?])
    }
}

/// `diff --require-signed`, once both signatures are valid: the later input
/// must be later, and about the same subject. Prints who signed what; time
/// and subject are what the signer declared.
pub fn check_signed_pair(signed: &[Verified; 2], before: &Snapshot, after: &Snapshot, allow: AllowPair) -> Result<()> {
    for (which, v, snap) in [("before", &signed[0], before), ("after", &signed[1], after)] {
        eprintln!(
            "aegisq: {which}: {v}; signer-declared time {}, signer-declared subject '{}'",
            if snap.generated.is_empty() { "(none)".into() } else { safe_text(&snap.generated, 64) },
            safe_text(&snap.subject, attest::MAX_SHOWN_NAME)
        );
    }
    let time = |s: &Snapshot| OffsetDateTime::parse(&s.generated, &Rfc3339).ok();
    let order = match (time(before), time(after)) {
        (Some(b), Some(a)) if a > b => None,
        (Some(b), Some(a)) if a == b => Some("both inputs declare the same time, so nothing shows which is later"),
        (Some(_), Some(_)) => Some("the later input declares an earlier time than the earlier one"),
        _ => Some("an input declares no time, or none in RFC 3339 form"),
    };
    let subject = match (before.subject.trim(), after.subject.trim()) {
        ("", _) | (_, "") => Some("an input declares no subject"),
        _ if before.subject != after.subject => Some("the inputs declare different subjects"),
        _ => None,
    };
    for (problem, allowed, flag) in
        [(order, allow.unordered, "--allow-unordered"), (subject, allow.subject_change, "--allow-subject-change")]
    {
        match problem {
            Some(why) if allowed => eprintln!("aegisq: warning: {why}; compared because of {flag}"),
            Some(why) => bail!("{why} (--require-signed; {flag} compares them all the same)"),
            None => {}
        }
    }
    Ok(())
}

/// What the caller of [`check_signed_pair`] accepts.
#[derive(Clone, Copy)]
pub struct AllowPair {
    pub unordered: bool,
    pub subject_change: bool,
}
