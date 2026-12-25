//! `aegisq attest` and `aegisq verify` (feature `experimental-signing`, off
//! by default, outside the stability contract, UNREVIEWED), and the check
//! behind `diff --require-signed`.
//!
//! AegisQ never signs and never holds a signing key: `attest` writes a
//! statement for an external signer, and `verify` checks a signature made
//! elsewhere (docs/design/signing.md).

use super::{read_capped, shown_path, write_out, MAX_REPORT_BYTES};
use aegisq_core::one_reading::NoReading;
use aegisq_core::untrusted::{is_unsafe_char, safe_text};
use aegisq_report::attest::{self, AllowedSigners, Verified, UNREVIEWED};
use aegisq_report::diff::{SignedInput, SignedPair, Snapshot};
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
    /// Report whose signature to check. A valid signature shows who vouched for these bytes, not when, and
    /// not that no newer report exists.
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

/// Whether two paths are one existing file, by whatever names.
fn same_file(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let id = |p: &Path| std::fs::metadata(p).ok().map(|m| (m.dev(), m.ino()));
        id(a).is_some() && id(a) == id(b)
    }
    #[cfg(not(unix))]
    {
        let id = |p: &Path| std::fs::canonicalize(p).ok();
        id(a).is_some() && id(a) == id(b)
    }
}

pub fn run_attest(a: AttestArgs) -> Result<ExitCode> {
    let name = file_name(&a.report)?;
    if let Some(out) = &a.output {
        if std::iter::once(&a.report).chain(&a.policy).any(|input| same_file(input, out)) {
            bail!("refusing to write {}: it is the file the statement is about", shown_path(out));
        }
    }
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
/// unreadable one, or a private key, is a usage error. One that the user
/// did not name must be a regular file: whoever can put a pipe where the
/// signature is expected would make the check wait for ever.
fn read_sig(path: &Path, named: bool) -> Result<std::result::Result<Vec<u8>, String>> {
    use std::io::Read;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    if !named {
        use std::os::unix::fs::OpenOptionsExt;
        // Opening a pipe that nobody writes to waits, too.
        opts.custom_flags(libc::O_NONBLOCK);
    }
    let file = opts.open(path).with_context(|| format!("reading {}", shown_path(path)))?;
    if !named && !file.metadata().with_context(|| format!("reading {}", shown_path(path)))?.is_file() {
        bail!("reading {}: it is not a regular file", shown_path(path));
    }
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

/// Check the value of `flag`, which names a signer. The error does not
/// repeat a value that is refused: it may be a secret pasted by mistake. A
/// valid one is shown later, beside the key that signed.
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
    let sig = read_sig(&sig_file, a.sig.is_some())?;
    // The signature first: an unsigned statement is not parsed. Both checks
    // read the same buffer.
    let outcome = sig.and_then(|sig| {
        let v = attest::verify_sshsig(statement.as_deref().unwrap_or(&report), &sig, &signers, &a.signer)?;
        let subject = statement.as_deref().map(|s| attest::check_statement(s, &report, &digest)).transpose()?;
        // The report may be no JSON at all: a table, or Markdown. (V5-3)
        match attest::check_signed_report(&report) {
            Ok(()) | Err(NoReading::NotJson) => {}
            Err(why) => return Err(format!("the signature is valid, and the report has no single reading: {why}")),
        }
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
    /// compared) must carry a valid signature at `<path>.sig` by `signer`,
    /// and must have one reading: another program that reads the signed
    /// report must not see another value where a key is repeated, also in
    /// another case (V5-2). Any failure is an error, so the diff exits 2.
    fn check(&self, path: &Path, bytes: &[u8], signer: &str) -> Result<Signed> {
        refuse_key(path, bytes)?;
        let sig_file = sig_path(path);
        if !sig_file.exists() {
            bail!("{} is unsigned: {} does not exist (--require-signed)", shown_path(path), shown_path(&sig_file));
        }
        let verified = read_sig(&sig_file, false)?
            .and_then(|sig| attest::verify_sshsig(bytes, &sig, &self.signers, signer))
            .map_err(|why| anyhow::anyhow!("no valid signature (--require-signed): {why}: {}", shown_path(path)))?;
        attest::check_signed_report(bytes)
            .map_err(|why| anyhow::anyhow!("{} cannot be compared (--require-signed): {why}", shown_path(path)))?;
        Ok(Signed { by: verified, sha256: attest::sha256_hex(bytes) })
    }

    /// Check the signature of each input; nothing is parsed before.
    pub fn signatures(&self, before: (&Path, &[u8]), after: (&Path, &[u8])) -> Result<[Signed; 2]> {
        Ok([self.check(before.0, before.1, self.before)?, self.check(after.0, after.1, self.after)?])
    }
}

/// An input whose signature verified.
pub struct Signed {
    by: Verified,
    sha256: String,
}

/// What the user says about the two signed inputs, beyond who signed them.
#[derive(Clone, Copy)]
pub struct Expected<'a> {
    /// `--before-sha256`: the digest of the earlier input.
    pub before_sha256: Option<&'a str>,
    /// `--after-sha256`: the digest of the later input.
    pub after_sha256: Option<&'a str>,
    /// `--after-not-before`: the earliest time the later input may declare.
    pub after_not_before: Option<&'a str>,
    /// `--subject`: the subject of both.
    pub subject: Option<&'a str>,
    /// `--allow-unordered`.
    pub unordered: bool,
    /// `--allow-subject-change`.
    pub subject_change: bool,
}

/// How far a clock may be ahead of ours.
const CLOCK_SKEW: time::Duration = time::Duration::hours(24);

/// The declared time of a report, when it has one that can be compared.
fn declared_time(s: &Snapshot) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(&s.generated, &Rfc3339).ok()
}

/// The values of [`Expected`], checked before a file is read.
pub fn check_expected(e: &Expected) -> Result<()> {
    for (flag, digest) in [("--before-sha256", e.before_sha256), ("--after-sha256", e.after_sha256)] {
        if digest.is_some_and(|h| h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit())) {
            bail!("{flag} needs the 64 hex digits of a SHA-256");
        }
    }
    if e.after_not_before.is_some_and(|t| OffsetDateTime::parse(t, &Rfc3339).is_err()) {
        bail!("--after-not-before needs a time in RFC 3339 form, for example 2026-01-31T00:00:00Z");
    }
    e.subject.map_or(Ok(()), super::check_subject)
}

/// `diff --require-signed`, once both signatures are valid: the later input
/// must be later, and about the same subject. Prints who signed what; time
/// and subject are what the signer declared. Returns what was checked, for
/// the diff itself.
///
/// None of this shows that the later input is the latest report: an older
/// one by the same signer passes, unless the user says which one it is
/// (`--after-sha256`) or how old it may be (`--after-not-before`). Without
/// either, the output says so (C2b-2). Nor does it show that the earlier
/// input is the baseline that is meant: an older one that already has the
/// regression hides it, unless the user names it (`--before-sha256`, V5-1).
pub fn check_signed_pair(signed: &[Signed; 2], before: &Snapshot, after: &Snapshot, expected: &Expected) -> Result<SignedPair> {
    let input = |v: &Signed, snap: &Snapshot| SignedInput {
        signer: v.by.signer.clone(),
        key_type: v.by.key_type.to_string(),
        key_fingerprint: v.by.fingerprint.clone(),
        sha256: v.sha256.clone(),
        // As parsed: the text in the report is somebody else's.
        declared_time: declared_time(snap).and_then(|t| t.format(&Rfc3339).ok()),
    };
    let mut pair = SignedPair {
        review: "UNREVIEWED",
        before: input(&signed[0], before),
        after: input(&signed[1], after),
        exceptions: Vec::new(),
        limits: Vec::new(),
    };
    for (which, v, snap, side) in [("before", &signed[0].by, before, &pair.before), ("after", &signed[1].by, after, &pair.after)] {
        eprintln!(
            "aegisq: {which}: {v}; signer-declared time {}, signer-declared subject '{}'",
            side.declared_time.as_deref().unwrap_or("(none in RFC 3339 form)"),
            safe_text(&snap.subject, attest::MAX_SHOWN_NAME)
        );
    }

    if expected.before_sha256.is_some_and(|h| !h.eq_ignore_ascii_case(&pair.before.sha256)) {
        bail!("the earlier input is not the report that --before-sha256 names (--require-signed)");
    }
    if expected.after_sha256.is_some_and(|h| !h.eq_ignore_ascii_case(&pair.after.sha256)) {
        bail!("the later input is not the report that --after-sha256 names (--require-signed)");
    }
    let times = (declared_time(before), declared_time(after));
    if let Some(earliest) = expected.after_not_before.and_then(|t| OffsetDateTime::parse(t, &Rfc3339).ok()) {
        if times.1.is_none_or(|a| a < earliest) {
            bail!("the later input declares no time at or after --after-not-before (--require-signed)");
        }
    }
    let order = match times {
        // Proven, so nothing accepts it (C2b-4).
        (Some(b), Some(a)) if a < b => {
            bail!("the later input declares an earlier time than the earlier one (--require-signed): are the two swapped?")
        }
        (Some(b), Some(a)) if a == b => Some("both inputs declare the same time, so nothing shows which is later"),
        (Some(_), Some(_)) => None,
        _ => Some("an input declares no time, or none in RFC 3339 form"),
    };
    let unclear = |s: &Snapshot| s.from_cbom.subject_altered || s.subject.trim().is_empty() || s.subject.contains(is_unsafe_char);
    if let Some(name) = expected.subject {
        if [before, after].iter().any(|s| unclear(s) || s.subject != name) {
            bail!("an input does not declare the subject that --subject names (--require-signed)");
        }
    }
    let subject = match (before.subject.trim(), after.subject.trim()) {
        ("", _) | (_, "") => Some("an input declares no subject"),
        _ if unclear(before) || unclear(after) => Some("an input declares a subject with invisible characters, or one too long to compare"),
        _ if before.subject != after.subject => Some("the inputs declare different subjects"),
        _ => None,
    };
    for (problem, allowed, flag) in
        [(order, expected.unordered, "--allow-unordered"), (subject, expected.subject_change, "--allow-subject-change")]
    {
        match problem {
            Some(why) if allowed => {
                eprintln!("aegisq: warning: {why}; compared because of {flag}");
                pair.exceptions.push(format!("{flag}: {why}"));
            }
            Some(why) => bail!("{why} (--require-signed; {flag} compares them all the same)"),
            None => {}
        }
    }

    pair.limits.push("the times and subjects are what the signers declared; nothing else vouches for them".into());
    if [times.0, times.1].iter().flatten().any(|t| *t > OffsetDateTime::now_utc() + CLOCK_SKEW) {
        pair.limits.push("an input declares a time in the future, so the order of the two times shows nothing".into());
    }
    if expected.before_sha256.is_none() {
        pair.limits.push(
            "nothing shows that the earlier input is the baseline that is meant: with an older report by the same signer, a finding \
             that was fixed and is back does not count as new. Name the baseline with --before-sha256"
                .into(),
        );
    }
    match (expected.after_sha256, expected.after_not_before) {
        (Some(_), _) => {}
        (None, Some(_)) => pair.limits.push(
            "the later input is not older than --after-not-before asks; a newer report may exist (--after-sha256 names the one to compare)"
                .into(),
        ),
        (None, None) => pair.limits.push(
            "nothing shows that the later input is the latest report: an older one by the same signer is accepted as well. Name it \
             with --after-sha256, or say how old it may be with --after-not-before"
                .into(),
        ),
    }
    if expected.subject.is_none() {
        pair.limits.push(
            "without `scan --subject`, the subject is only the name of the scanned directory, so reports of two systems can have the \
             same one; --subject says which one to expect"
                .into(),
        );
    }
    for l in &pair.limits {
        eprintln!("aegisq: note: {l}");
    }
    Ok(pair)
}
