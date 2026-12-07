//! `aegisq attest` and `aegisq verify` (feature `experimental-signing`, off
//! by default, outside the stability contract, UNREVIEWED), and the check
//! behind `diff --require-signed`.
//!
//! AegisQ never signs and never holds a signing key: `attest` writes a
//! statement for an external signer, and `verify` checks a signature made
//! elsewhere (docs/design/signing.md).

use super::{read_capped, write_out, MAX_REPORT_BYTES};
use aegisq_report::attest::{self, AllowedSigners, UNREVIEWED};
use anyhow::{bail, Context, Result};
use clap::ValueEnum;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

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
    /// In-toto statement from `aegisq attest` (or its DSSE envelope): the signature is over the statement, which must name the report's SHA-256.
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
    let name = path.file_name().with_context(|| format!("{} has no file name", path.display()))?;
    match name.to_str() {
        Some(n) => Ok(n.to_string()),
        None => bail!("{} has a file name that is not UTF-8", path.display()),
    }
}

pub fn run_attest(a: AttestArgs) -> Result<ExitCode> {
    let name = file_name(&a.report)?;
    let report = read_capped(&a.report, MAX_REPORT_BYTES)?;
    let policy_sha256 = match &a.policy {
        Some(p) => Some(attest::sha256_hex(&read_capped(p, attest::MAX_POLICY_BYTES)?)),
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
    let signers = AllowedSigners::parse(&bytes).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
    if signers.skipped_key_types > 0 {
        eprintln!(
            "aegisq: {}: {} entr{} with key types other than Ed25519 and ECDSA P-256 ignored",
            path.display(),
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
    let file = std::fs::File::open(path).with_context(|| format!("reading {}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(attest::MAX_SIGNATURE_BYTES + 1).read_to_end(&mut bytes).with_context(|| format!("reading {}", path.display()))?;
    attest::refuse_private_key(&path.display().to_string(), &bytes).map_err(anyhow::Error::msg)?;
    if bytes.len() as u64 > attest::MAX_SIGNATURE_BYTES {
        return Ok(Err(format!("{} is larger than {} bytes, so it is not an SSH signature", path.display(), attest::MAX_SIGNATURE_BYTES)));
    }
    Ok(Ok(bytes))
}

pub fn run_verify(a: VerifyArgs) -> Result<ExitCode> {
    println!("{UNREVIEWED}");
    let signers = load_signers(&a.allowed_signers)?;
    let report = read_capped(&a.report, MAX_REPORT_BYTES)?;
    let digest = attest::sha256_hex(&report);
    let (signed_path, signed) = match &a.statement {
        Some(s) => (s.clone(), Some(read_capped(s, attest::MAX_STATEMENT_BYTES)?)),
        None => (a.report.clone(), None),
    };
    let sig_file = a.sig.clone().unwrap_or_else(|| sig_path(&signed_path));
    let sig = read_sig(&sig_file)?;
    let outcome = sig.and_then(|sig| {
        if let Some(statement) = &signed {
            attest::check_statement(statement, &digest)?;
        }
        attest::verify_sshsig(signed.as_deref().unwrap_or(&report), &sig, &signers)
    });
    match outcome {
        Ok(v) => {
            match &a.statement {
                Some(s) => println!("verified: {} (sha256 {digest}) is a subject of {}, {v}", a.report.display(), s.display()),
                None => println!("verified: {} (sha256 {digest}), {v}", a.report.display()),
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(why) => {
            eprintln!("aegisq: verification failed for {}: {why}", a.report.display());
            Ok(ExitCode::from(1))
        }
    }
}

/// `diff --require-signed`: `bytes` (already read from `path`, and the same
/// bytes that will be compared) must carry a valid signature at `<path>.sig`
/// from `signers`. Any failure is an error, so the diff exits 2.
pub fn require_signed(path: &Path, bytes: &[u8], signers: &AllowedSigners) -> Result<()> {
    let sig_file = sig_path(path);
    if !sig_file.exists() {
        bail!("{} is unsigned: {} does not exist (--require-signed)", path.display(), sig_file.display());
    }
    let sig = read_sig(&sig_file)?;
    match sig.and_then(|sig| attest::verify_sshsig(bytes, &sig, signers)) {
        Ok(v) => {
            eprintln!("aegisq: {}: {v}", path.display());
            Ok(())
        }
        Err(why) => bail!("{} has no valid signature (--require-signed): {why}", path.display()),
    }
}

/// Load the allowed signers for `diff --require-signed`, labelled UNREVIEWED.
pub fn signers_for_diff(path: &Path) -> Result<AllowedSigners> {
    eprintln!("{UNREVIEWED}");
    load_signers(path)
}
