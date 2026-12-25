//! The subcommands, one module each, and what several of them share: report
//! output (`OutputArgs`, [`emit`], [`write_out`]) and policy loading
//! (`PolicyArgs`, [`resolve_policy`]).

#[cfg(feature = "experimental-signing")]
pub mod attest;
#[cfg(feature = "bench")]
pub mod bench;
pub mod classify;
pub mod diff;
pub mod generate;
pub mod mosca;
pub mod policy;
#[cfg(feature = "experimental-data-policy")]
pub mod policy_lint;
#[cfg(feature = "experimental-data-policy")]
pub mod policy_resolve;
#[cfg(feature = "experimental-data-policy")]
pub mod policy_test;
#[cfg(feature = "probe")]
pub mod probe;
pub mod scan;

use aegisq_core::untrusted::{safe_identifier, safe_name, terminal_document};
use aegisq_policy::{EvidenceCoverage, Policy, PolicyOrigin, Priority};
use aegisq_report::{cbom, markdown, pretty_json, sarif, text, Gate, GateOutcome, Report};
use anyhow::{bail, Context, Result};
use clap::ValueEnum;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use time::OffsetDateTime;

#[derive(Clone, Copy, ValueEnum)]
pub enum Format {
    Text,
    Json,
    Cbom,
    Sarif,
    Markdown,
}

/// Report formats, destinations and the CI gate.
#[derive(clap::Args)]
pub struct OutputArgs {
    /// Output format for stdout (or --output).
    #[arg(long, short, value_enum, default_value = "text")]
    pub format: Format,
    /// Write the --format output to this file instead of stdout.
    #[arg(long, short)]
    pub output: Option<PathBuf>,
    /// Also write a CycloneDX 1.6 CBOM to this file.
    #[arg(long)]
    pub cbom: Option<PathBuf>,
    /// Also write SARIF 2.1.0 to this file.
    #[arg(long)]
    pub sarif: Option<PathBuf>,
    /// Also write a Markdown migration report to this file.
    #[arg(long)]
    pub markdown: Option<PathBuf>,
    /// Also write AegisQ JSON to this file.
    #[arg(long)]
    pub json: Option<PathBuf>,
    /// Hide findings below this priority in text output.
    #[arg(long, default_value = "low")]
    pub min_priority: String,
    /// Exit with status 1 if any finding is at or above this priority, or if
    /// the scan or probe is incomplete (see --allow-incomplete).
    #[arg(long)]
    pub fail_on: Option<String>,
}

/// Where the risk assumptions come from.
#[derive(clap::Args)]
pub struct PolicyArgs {
    /// Policy file. `scan` defaults to <path>/aegisq.toml when present.
    #[arg(long, short)]
    pub config: Option<PathBuf>,
    /// Override the default data confidentiality lifetime X (years).
    #[arg(long)]
    pub data_lifetime: Option<f64>,
    /// Override the default migration time Y (years).
    #[arg(long)]
    pub migration_years: Option<f64>,
}

pub fn parse_priority(s: &str) -> Result<Priority> {
    Priority::parse(s).with_context(|| format!("unknown priority '{s}' (critical, high, medium, low, info)"))
}

fn load_policy(explicit: Option<&Path>, root: &Path) -> Result<(Policy, Option<PathBuf>)> {
    if let Some(p) = explicit {
        return Ok((Policy::from_file(p)?, Some(p.to_path_buf())));
    }
    let candidate = if root.is_dir() { root.join("aegisq.toml") } else { root.with_file_name("aegisq.toml") };
    match read_found(&candidate, aegisq_policy::config::MAX_POLICY_BYTES as u64)? {
        Some(bytes) => Ok((Policy::from_bytes(&shown_path(&candidate), &bytes)?, Some(candidate))),
        None => Ok((Policy::default(), None)),
    }
}

/// Read a file AegisQ found in a scanned tree rather than one the user
/// named: a symbolic link is refused, never followed, so a planted link
/// cannot make AegisQ read (and quote back in an error) a file elsewhere,
/// and a FIFO does not block. The type comes from the open handle and the
/// read stops one byte past `cap` (AQ-08). `None`: there is no such file.
fn read_found(path: &Path, cap: u64) -> Result<Option<Vec<u8>>> {
    use std::io::Read;
    let shown = shown_path(path);
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {shown}")),
        Ok(m) if m.file_type().is_symlink() => {
            bail!("{shown} is a symbolic link; not followed (name the file with --config to use it)")
        }
        Ok(m) if !m.is_file() => return Ok(None),
        Ok(_) => {}
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).with_context(|| format!("reading {shown}: it changed while it was opened"))?;
    if !file.metadata().with_context(|| format!("reading {shown}"))?.is_file() {
        bail!("{shown} changed while it was opened; not read");
    }
    let mut bytes = Vec::new();
    file.take(cap + 1).read_to_end(&mut bytes).with_context(|| format!("reading {shown}"))?;
    if bytes.len() as u64 > cap {
        bail!("{shown} is larger than {cap} bytes; not read");
    }
    Ok(Some(bytes))
}

/// Write an output file. Reports map an organisation's weaknesses, so on Unix
/// a new file is created owner-only (0600). A symbolic link at `path` is
/// never followed (O_NOFOLLOW), so a planted link cannot redirect a report or
/// overwrite its target. An existing regular file keeps its permissions.
pub fn write_out(path: &Path, content: &str) -> Result<()> {
    use std::io::Write;
    let is_link = || std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink());
    let refuse = || anyhow::anyhow!("refusing to write {}: it is a symbolic link", shown_path(path));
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
        Err(e) => return Err(e).with_context(|| format!("writing {}", shown_path(path))),
    };
    file.write_all(content.as_bytes()).with_context(|| format!("writing {}", shown_path(path)))
}

/// The policy for a run: `--config`, else (with a scan `root`) the
/// `aegisq.toml` next to it, else the default; then the lifetime overrides.
pub fn resolve_policy(p: &PolicyArgs, root: Option<&Path>) -> Result<(Policy, Option<PathBuf>)> {
    let (mut policy, policy_path) = match root {
        Some(root) => load_policy(p.config.as_deref(), root)?,
        None => match &p.config {
            Some(c) => (Policy::from_file(c)?, Some(c.clone())),
            None => (Policy::default(), None),
        },
    };
    for s in &policy.scopes {
        if let Some(why) = s.patterns.iter().find_map(|p| aegisq_policy::config::unlikely_path(p)) {
            eprintln!("aegisq: warning: scope '{}': a pattern in paths {why}", safe_name(&s.name));
        }
    }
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

/// Whether the policy file of a scan of `root` came from the scanned tree
/// itself, whose author can then name the scopes that `policy check` rules
/// select. `named` is the file given with `--config`; without one the file
/// was found next to the scanned files. A named file counts as part of the
/// tree when it, or the file it links to, is inside it. A location that
/// cannot be resolved counts as inside.
pub fn policy_origin(named: Option<&Path>, root: &Path) -> PolicyOrigin {
    let outside = || -> Option<bool> {
        let named = named?;
        let mut root = std::fs::canonicalize(root).ok()?;
        if !root.is_dir() {
            root.pop();
        }
        let dir = named.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let entry = std::fs::canonicalize(dir).ok()?.join(named.file_name()?);
        let file = std::fs::canonicalize(named).ok()?;
        Some(!entry.starts_with(&root) && !file.starts_with(&root))
    };
    if outside() == Some(true) {
        PolicyOrigin::NamedFile
    } else {
        PolicyOrigin::ScannedTree
    }
}

/// Where `target` is in its repository, from the root: `.` for the root, and
/// `None` in none. `aegisq diff` compares it, so that a later scan of a part
/// does not read as a repair of the rest. Only the names below the root are
/// in it: no home directory, and no user.
pub fn path_in_repository(target: &Path) -> Option<String> {
    let target = std::fs::canonicalize(target).ok()?;
    let mut found = None;
    for root in target.ancestors().filter(|p| p.parent().is_some()) {
        let git = root.join(".git");
        let Ok(kind) = std::fs::symlink_metadata(&git) else { continue };
        found = Some(root);
        // A submodule is part of the repository around it. (Its `.git` is a
        // file, as that of a worktree is, which stands for itself.)
        let submodule = kind.is_file() && read_capped(&git, 64 * 1024).is_ok_and(|b| String::from_utf8_lossy(&b).contains("/modules/"));
        if !submodule {
            break;
        }
    }
    let root = found.filter(|r| *r != Path::new("/home") && *r != Path::new("/Users"))?;
    let names: Option<Vec<&str>> = target.strip_prefix(root).ok()?.iter().map(|n| n.to_str()).collect();
    let path = names?.join("/");
    // Replacing a character could make two paths one.
    if path.chars().count() > 4096 || path.chars().any(aegisq_core::untrusted::is_unsafe_char) {
        return None;
    }
    Some(if path.is_empty() { ".".into() } else { path })
}

/// Native JSON reports larger than this are refused rather than parsed.
/// CBOMs have their own, smaller cap ([`aegisq_report::cbom_in::MAX_CBOM_BYTES`]).
pub const MAX_REPORT_BYTES: u64 = 256 * 1024 * 1024;

/// A path for a message: on one line, so that a file name cannot forge
/// another one.
pub fn shown_path(path: &Path) -> String {
    aegisq_core::untrusted::safe_text(&path.display().to_string(), 4096)
}

/// Check a `--subject`: one line of text that looks like what it is, so that
/// equal names are equal. The value is not repeated.
pub fn check_subject(name: &str) -> Result<()> {
    const MAX: usize = 256;
    if name.trim().is_empty() || name.trim() != name || name.chars().count() > MAX || name.contains(aegisq_core::untrusted::is_unsafe_char)
    {
        bail!("--subject needs 1 to {MAX} visible characters, without a space at either end");
    }
    Ok(())
}

/// Read a whole file, refusing (an error, exit 2) one larger than `cap` bytes.
pub fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>> {
    use std::io::Read;
    let file = std::fs::File::open(path).with_context(|| format!("reading {}", shown_path(path)))?;
    let mut bytes = Vec::new();
    file.take(cap + 1).read_to_end(&mut bytes).with_context(|| format!("reading {}", shown_path(path)))?;
    if bytes.len() as u64 > cap {
        bail!("{} is larger than {cap} bytes", shown_path(path));
    }
    Ok(bytes)
}

/// Parse the input of `diff` or `policy check`, already read from `path`: an
/// AegisQ JSON report or a CycloneDX 1.6 CBOM, told apart by content.
pub fn parse_snapshot(path: &Path, bytes: &[u8]) -> Result<aegisq_report::diff::Snapshot> {
    aegisq_report::diff::Snapshot::from_bytes(bytes).with_context(|| format!("{} cannot be read", shown_path(path)))
}

/// Whether a gate over a finished report may pass, as far as its coverage
/// goes: what an incomplete scan did not analyse is not in the report, so
/// "no violation" would say more than is known. False fails the gate.
pub fn check_coverage(input: &str, coverage: Option<&EvidenceCoverage>, allow_incomplete: bool, gate: &str) -> bool {
    match coverage {
        Some(c) if !c.complete => {
            eprintln!("aegisq: {input} is from an incomplete scan, the evidence is inconclusive: {}", c.why());
            if allow_incomplete {
                eprintln!("aegisq: --allow-incomplete: not failed although the scan was incomplete; this is not a security pass");
            } else {
                eprintln!("aegisq: {gate} also fails on an incomplete scan; --allow-incomplete turns that off for advisory runs");
            }
            allow_incomplete
        }
        Some(_) => true,
        None => {
            eprintln!("aegisq: note: {input} does not say whether its scan was complete (written before AegisQ 1.1 or by another tool)");
            true
        }
    }
}

pub fn now_utc() -> OffsetDateTime {
    OffsetDateTime::now_utc().replace_nanosecond(0).expect("zero is a valid nanosecond")
}

/// The warning printed when a deprecated flag is used.
#[cfg_attr(not(test), expect(dead_code, reason = "used by `deprecated`, which nothing calls yet"))]
pub fn deprecation_warning(flag: &str, since: &str, instead: Option<&str>) -> String {
    let mut w = format!("aegisq: warning: {flag} is deprecated since {since} and will be removed in the next major release");
    if let Some(new) = instead {
        w.push_str(&format!("; use {new} instead"));
    }
    w
}

/// Write `text` to standard output. When that fails, say so and end the
/// process with exit status 2: a result nobody got is not a result. A closed
/// standard output is not noticed: the runtime opens `/dev/null` in its
/// place, and that looks like a caller that wants no output (V5-5).
pub fn to_stdout(text: &str) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    if let Err(e) = out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        to_stderr(&format!("aegisq: writing to standard output: {e}"));
        std::process::exit(2);
    }
}

/// Write `line` to standard error, and end the process with exit status 2
/// when that fails: a warning that is lost would make a result look better
/// than it is.
pub fn to_stderr(line: &str) {
    use std::io::Write;
    if std::io::stderr().lock().write_all(format!("{line}\n").as_bytes()).is_err() {
        std::process::exit(2);
    }
}

/// `message` as it is written to stderr, line by line.
pub fn terminal_message(message: &str) -> String {
    message.split('\n').map(|l| safe_identifier(l, MAX_STDERR_LINE)).collect::<Vec<_>>().join("\n")
}

/// The most characters of one line on stderr.
const MAX_STDERR_LINE: usize = 8000;

/// Pass a deprecated flag's value through, warning on stderr when it was
/// given (docs/STABILITY.md, "Deprecating a flag"). A flag that is renamed
/// or removed keeps working, listed in `--help` and in the pinned flag
/// lists, for at least one minor release before the major release that
/// removes it:
///
/// ```ignore
/// /// Deprecated since 1.2.0: use --fail-on.
/// #[arg(long)]
/// gate: Option<String>,
/// // ...
/// let fail_on = deprecated(a.gate.take(), "--gate", "1.2.0", Some("--fail-on")).or(a.fail_on);
/// ```
///
/// A switch passes `flag.then_some(())`. No flag is deprecated yet.
#[cfg_attr(not(test), expect(dead_code, reason = "no flag is deprecated yet; remove this attribute with the first use"))]
pub fn deprecated<T>(value: Option<T>, flag: &str, since: &str, instead: Option<&str>) -> Option<T> {
    if value.is_some() {
        eprintln!("{}", deprecation_warning(flag, since, instead));
    }
    value
}

/// The flags of `scan` and `probe` on an incomplete result.
#[derive(Clone, Copy)]
pub struct Incomplete {
    /// `--fail-on-incomplete`.
    pub fail: bool,
    /// `--allow-incomplete`.
    pub allow: bool,
}

fn run_kind(report: &Report) -> &'static str {
    if report.live_probe {
        "probe"
    } else {
        "scan"
    }
}

/// The `tripped_by` line of an incomplete scan or probe.
fn incomplete_trip(report: &Report) -> String {
    format!("incomplete {}: the evidence is inconclusive", run_kind(report))
}

/// The exit-status gate: `--fail-on` fails on findings at or above the
/// threshold and, unless `--allow-incomplete`, on an incomplete result;
/// `--fail-on-incomplete` fails on an incomplete result alone. Without
/// either, a run is exploratory and never fails on what it found.
pub fn gate(report: &Report, out: &OutputArgs, incomplete: Incomplete) -> Result<Gate> {
    let threshold = out.fail_on.as_deref().map(parse_priority).transpose()?;
    let fail_on_incomplete = (threshold.is_some() && !incomplete.allow) || incomplete.fail;
    let mut tripped_by = Vec::new();
    if let Some(t) = threshold {
        let hits = report.active().filter(|f| f.assessment.priority <= t).count();
        if hits > 0 {
            tripped_by.push(format!("{hits} finding(s) at or above '{}'", t.label()));
        }
    }
    if fail_on_incomplete && report.is_incomplete() {
        tripped_by.push(incomplete_trip(report));
    }
    let outcome = if threshold.is_none() && !incomplete.fail {
        GateOutcome::NotGated
    } else if !tripped_by.is_empty() {
        GateOutcome::Tripped
    } else if report.is_incomplete() {
        GateOutcome::Inconclusive
    } else {
        GateOutcome::PassedForDeclaredScope
    };
    Ok(Gate {
        fail_on: threshold.map(|t| t.label().to_string()),
        fail_on_incomplete,
        allow_incomplete: incomplete.allow,
        outcome,
        tripped_by,
    })
}

/// Say on stderr why the result is incomplete and what the gate made of it,
/// and give the exit status: `code`, that of [`emit`], or 1 if the gate in
/// the report tripped.
pub fn gate_status(report: &Report, code: ExitCode, incomplete: Incomplete) -> ExitCode {
    let kind = run_kind(report);
    let Some(c) = &report.coverage else { return code };
    if !c.complete {
        // A scan has one line for each kind of gap, a probe one for each
        // target with any.
        const SHOWN: usize = 16;
        let mut why: Vec<&str> = c.incomplete_because().take(SHOWN).collect();
        let more = c.coverage_failures.len() - why.len();
        let more = format!("and {more} more (see the report)");
        if c.coverage_failures.len() > SHOWN {
            why.push(&more);
        }
        eprintln!("aegisq: incomplete {kind}, the evidence is inconclusive: {}", why.join("; "));
    }
    let Some(g) = &c.gate else { return code };
    if g.tripped_by.contains(&incomplete_trip(report)) && !incomplete.fail {
        eprintln!(
            "aegisq: --fail-on also fails an incomplete {kind}; --allow-incomplete exits 0 for advisory runs, \
             without making the {kind} complete"
        );
    }
    if g.outcome == GateOutcome::Inconclusive {
        eprintln!(
            "aegisq: --allow-incomplete: exit status 0 although the {kind} is incomplete; this is not a security \
             pass, and the report still says the evidence is inconclusive"
        );
    }
    if g.outcome == GateOutcome::Tripped {
        ExitCode::from(1)
    } else {
        code
    }
}

/// Write the report in every requested format and apply the --fail-on gate.
/// With `reproducible`, the CBOM serial number is derived from its content
/// instead of being random.
pub fn emit(report: &Report, out: &OutputArgs, reproducible: bool) -> Result<ExitCode> {
    let min = parse_priority(&out.min_priority)?;
    let fail_on = out.fail_on.as_deref().map(parse_priority).transpose()?;
    let serial = uuid::Uuid::new_v4().to_string();
    let render = |f: Format| -> String {
        match f {
            Format::Text => terminal_document(text::to_text(report, min)),
            Format::Json => report.to_json(),
            Format::Cbom if reproducible => pretty_json(&cbom::to_cbom_reproducible(report)),
            Format::Cbom => pretty_json(&cbom::to_cbom(report, &serial)),
            Format::Sarif => pretty_json(&sarif::to_sarif(report)),
            Format::Markdown => terminal_document(markdown::to_markdown(report)),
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
            eprintln!("wrote {}", shown_path(p));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deprecation_warning_names_the_flag_the_release_and_the_replacement() {
        assert_eq!(
            deprecation_warning("--gate", "1.2.0", Some("--fail-on")),
            "aegisq: warning: --gate is deprecated since 1.2.0 and will be removed in the next major release; use --fail-on instead"
        );
        assert_eq!(
            deprecation_warning("--legacy", "1.3.0", None),
            "aegisq: warning: --legacy is deprecated since 1.3.0 and will be removed in the next major release"
        );
    }

    #[test]
    fn a_deprecated_flag_keeps_its_value() {
        assert_eq!(deprecated(Some(3), "--old", "1.2.0", Some("--new")), Some(3));
        assert_eq!(deprecated(None::<u8>, "--old", "1.2.0", None), None);
        assert_eq!(deprecated(Some(()), "--switch", "1.2.0", None), Some(()));
    }
}
