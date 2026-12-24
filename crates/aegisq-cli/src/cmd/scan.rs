//! `aegisq scan`: discovery over a directory or file.

use super::{emit, now_utc, parse_priority, resolve_policy, OutputArgs, PolicyArgs};
use aegisq_core::AiAsset;
use aegisq_discovery::binary::oci;
use aegisq_discovery::{scan, scan_kms_exports, ScanOptions, ScanResult};
use aegisq_discovery::{GapClass, LANGUAGES_WITH_RULES};
use aegisq_policy::assess_all;
use aegisq_report::{Coverage, CoverageItem, Gate, GateOutcome, Report, RuntimeSelection, Scope};
use anyhow::{bail, Context, Result};
use std::path::PathBuf;
use std::process::ExitCode;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

#[derive(clap::Args)]
pub struct ScanArgs {
    /// Directory or file to scan.
    #[arg(required_unless_present_any = ["image", "kms_export"])]
    path: Option<PathBuf>,
    /// Scan a container image at a local path instead: an OCI image layout
    /// (a directory, or a tarball of one) or a `docker save` tarball. Images
    /// are never pulled: export one first (docker save, skopeo copy).
    #[arg(long, value_name = "PATH", conflicts_with = "path")]
    image: Option<String>,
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
    /// Use line rules only: no syntax-aware parsing of any language.
    #[arg(long)]
    no_syntax: bool,
    /// Exit with status 1 if the scan is incomplete: files in languages
    /// without rules, dependency or build directories not entered, or files
    /// too large, unreadable or without syntax analysis. Implied by
    /// --fail-on. The report says what was left out in every format either
    /// way.
    #[arg(long)]
    fail_on_incomplete: bool,
    /// With --fail-on, do not fail because the scan is incomplete: for
    /// advisory runs only. Findings at or above the threshold still fail.
    /// The report still says the scan is incomplete and its evidence
    /// inconclusive: this is never a pass.
    #[arg(long, requires = "fail_on", conflicts_with = "fail_on_incomplete")]
    allow_incomplete: bool,
    /// Also read Terraform state (*.tfstate) for KMS and TLS key specs,
    /// through the same attribute allow-list as .tf files. State can hold
    /// secrets and private keys in plain text, so it is skipped by default;
    /// no other value from it reaches the report.
    #[arg(long)]
    include_tfstate: bool,
    /// Also read FILE as a cloud KMS CLI export (aws kms describe-key,
    /// gcloud kms keys list --format=json, az keyvault key show), whatever
    /// its name or encoding: for exports that are not saved as .json, which
    /// are recognised by shape. Only key specs and usage are read, through
    /// a field allow-list. Repeatable; without PATH, only these files are
    /// read.
    #[arg(long, value_name = "FILE", conflicts_with = "image")]
    kms_export: Vec<PathBuf>,
    /// Byte-identical output for the same input: the clock (report time and
    /// certificate lifetimes) is fixed to SOURCE_DATE_EPOCH, or to
    /// 1970-01-01T00:00:00Z when it is unset, and the CBOM serial number is
    /// derived from the CBOM's content. Setting SOURCE_DATE_EPOCH alone has
    /// the same effect.
    #[arg(long)]
    reproducible: bool,
    #[cfg(feature = "experimental-ai")]
    #[command(flatten)]
    ai: AiArgs,
}

/// AI and shadow-AI discovery (docs/design/aibom.md), behind the
/// non-default `experimental-ai` feature: `--ai` and `--aibom` (PLAN_2.0
/// W1-01) and `--inventory-feed` (W1-03).
#[cfg(feature = "experimental-ai")]
#[derive(clap::Args)]
struct AiArgs {
    /// Also discover AI SDKs, endpoints, MCP servers and AI credentials (experimental, UNREVIEWED).
    #[arg(long)]
    ai: bool,
    /// Also write a CycloneDX 1.6 AIBOM to this file (experimental, UNREVIEWED).
    #[arg(long, value_name = "PATH", requires = "ai")]
    aibom: Option<PathBuf>,
    /// Also write the crypto and AI inventory feed, as JSON Lines, to this file (experimental, UNREVIEWED).
    #[arg(long, value_name = "PATH")]
    inventory_feed: Option<PathBuf>,
    /// The subject the inventory feed's records carry, unique across repositories (for example
    /// $GITHUB_REPOSITORY); without it, the scanned directory's or image's own name (experimental, UNREVIEWED).
    #[arg(long, value_name = "NAME", requires = "inventory_feed")]
    feed_subject: Option<String>,
    /// Also read per-user MCP client configurations at known locations in
    /// the home directory (Claude Code, Claude Desktop, Cursor, VS Code,
    /// Windsurf, Gemini CLI and others), reported as ~/...; nothing else
    /// outside the scanned tree is read (experimental, UNREVIEWED).
    // Not with --image: an image is not this machine's configuration, and
    // the image scan does not read the home directory.
    #[arg(long, requires = "ai", conflicts_with = "image")]
    ai_user_configs: bool,
    /// An exact host name of the organisation's AI gateway: an SDK client whose base URL resolves to it is
    /// reported with route `gateway`. Repeatable; no wildcards or patterns, and a provider API host is never
    /// `gateway` (experimental, UNREVIEWED).
    #[arg(long, value_name = "HOST", requires = "ai")]
    ai_gateway_host: Vec<String>,
    /// Also take the approved gateway hosts from this data-policy file's `[discovery.ai] approved_hosts`
    /// (schema_version = 2, an org policy or the effective policy from `aegisq policy resolve`). Read from this
    /// path only, never fetched (experimental, UNREVIEWED).
    #[arg(long, value_name = "FILE", requires = "ai")]
    data_policy: Option<PathBuf>,
}

/// At most this many approved gateway hosts, from the flags and the policy
/// file together.
#[cfg(feature = "experimental-ai")]
const MAX_GATEWAY_HOSTS: usize = 256;

/// The approved gateway hosts of `scan --ai`: every `--ai-gateway-host`,
/// then the `[discovery.ai] approved_hosts` of `--data-policy` (PLAN_2.0
/// W1-08c). Exact, lower-case host names only; an invalid one is a usage
/// error that never prints the value. Only an org or effective policy is
/// read: a project policy cannot approve hosts (`policy resolve` refuses
/// it as an org-only element), so it is refused here too.
#[cfg(feature = "experimental-ai")]
fn gateway_hosts(a: &AiArgs) -> Result<Vec<String>> {
    use aegisq_policy::data::format::{self, Document, Level};
    let mut hosts = Vec::new();
    for (i, h) in a.ai_gateway_host.iter().enumerate() {
        if !format::valid_host(h) {
            bail!(
                "--ai-gateway-host (number {}) must be an exact lower-case host name: no wildcard, pattern, scheme, port, \
                 path or trailing dot",
                i + 1
            );
        }
        hosts.push(h.clone());
    }
    if let Some(path) = &a.data_policy {
        let doc = format::read_file(path).with_context(|| format!("--data-policy: data-policy file {}", path.display()))?;
        let Document::Policy(p) = doc else {
            bail!("--data-policy: {} is a waiver file, not a data policy", path.display());
        };
        if p.level() == Level::Project {
            bail!(
                "--data-policy: {} is a project policy, which cannot approve hosts; give the org policy or the effective \
                 policy that `aegisq policy resolve` writes",
                path.display()
            );
        }
        // The parser has already refused anything but exact host names.
        hosts.extend(p.file.discovery.iter().flat_map(|d| d.ai.iter()).flat_map(|ai| ai.approved_hosts.iter().flatten()).cloned());
    }
    hosts.sort();
    hosts.dedup();
    if hosts.len() > MAX_GATEWAY_HOSTS {
        bail!("more than {MAX_GATEWAY_HOSTS} approved gateway hosts");
    }
    let providers = hosts.iter().filter(|h| aegisq_discovery::ai::callsite::is_provider_host(h)).count();
    if providers > 0 {
        eprintln!(
            "aegisq: {providers} approved gateway host(s) are AI provider API hosts; a base URL to a provider host is \
             reported as route `provider`, never `gateway`"
        );
    }
    Ok(hosts)
}

/// The home directory for `--ai-user-configs`: `HOME` (`USERPROFILE` on
/// Windows), which must be set to an absolute path. The error never prints
/// the value.
#[cfg(feature = "experimental-ai")]
fn user_home() -> Result<PathBuf> {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    match std::env::var_os(var).map(PathBuf::from) {
        Some(p) if p.is_absolute() => Ok(p),
        _ => bail!("--ai-user-configs: the home directory is not known ({var} is unset, empty or not an absolute path)"),
    }
}

/// A directory or file scan with the AI rules as well (`--ai`).
#[cfg(feature = "experimental-ai")]
fn scan_ai(path: &std::path::Path, opts: &ScanOptions) -> Result<(ScanResult, Option<Vec<AiAsset>>)> {
    eprintln!("aegisq: --ai is experimental and UNREVIEWED: AI discovery is heuristic and its output is outside the stability contract");
    if opts.ai_user_home.is_some() {
        eprintln!(
            "aegisq: --ai-user-configs reads per-user MCP client configurations outside the scanned tree, \
             at fixed locations in the home directory, reported as ~/..."
        );
    }
    let (result, assets) = aegisq_discovery::scan_with_ai(path, opts)?;
    Ok((result, Some(assets)))
}

#[cfg(not(feature = "experimental-ai"))]
fn scan_ai(_: &std::path::Path, _: &ScanOptions) -> Result<(ScanResult, Option<Vec<AiAsset>>)> {
    unreachable!("--ai exists only with the experimental-ai feature")
}

/// A container image scan with the AI rules on every layer member (`--ai --image`).
#[cfg(feature = "experimental-ai")]
fn scan_image_ai(path: &std::path::Path, opts: &ScanOptions) -> Result<(ScanResult, Option<Vec<AiAsset>>)> {
    eprintln!("aegisq: --ai is experimental and UNREVIEWED: AI discovery is heuristic and its output is outside the stability contract");
    let (result, assets) = oci::scan_image_with_ai(path, opts)?;
    Ok((result, Some(assets)))
}

#[cfg(not(feature = "experimental-ai"))]
fn scan_image_ai(_: &std::path::Path, _: &ScanOptions) -> Result<(ScanResult, Option<Vec<AiAsset>>)> {
    unreachable!("--ai exists only with the experimental-ai feature")
}

/// The scan clock, and whether output must be reproducible. SOURCE_DATE_EPOCH
/// (https://reproducible-builds.org/specs/source-date-epoch/), when set and
/// not empty, fixes the clock and implies `--reproducible`; a malformed value
/// is a usage error. `--reproducible` without it fixes the clock at the Unix
/// epoch.
pub(super) fn scan_clock(reproducible: bool) -> Result<(OffsetDateTime, bool)> {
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

pub fn run(a: ScanArgs) -> Result<ExitCode> {
    #[cfg(feature = "experimental-ai")]
    let ai = a.ai.ai;
    #[cfg(not(feature = "experimental-ai"))]
    let ai = false;
    if ai && a.path.is_none() && a.image.is_none() {
        bail!("--ai needs a path to scan or --image");
    }
    // Validate output flags before doing any work.
    parse_priority(&a.out.min_priority)?;
    a.out.fail_on.as_deref().map(parse_priority).transpose()?;
    // A registry reference or URL is refused before anything is read.
    let image = a.image.as_deref().map(oci::check_local).transpose()?;
    let target = match (&image, &a.path, a.kms_export.first()) {
        (Some(p), _, _) | (None, Some(p), _) | (None, None, Some(p)) => p.clone(),
        (None, None, None) => bail!("a path to scan, --image or --kms-export is required"),
    };
    let (policy, policy_path) = resolve_policy(&a.policy, Some(&target))?;
    let (now, reproducible) = scan_clock(a.reproducible)?;
    // The feed subject is checked before any work; the error never prints it.
    #[cfg(feature = "experimental-ai")]
    if a.ai.feed_subject.as_deref().is_some_and(|s| !aegisq_report::feed::valid_subject(s)) {
        bail!(
            "--feed-subject must be 1 to {} characters, not only whitespace, without control characters or a credential",
            aegisq_report::feed::MAX_SUBJECT
        );
    }

    #[cfg(feature = "experimental-ai")]
    let ai_user_home = if a.ai.ai_user_configs { Some(user_home()?) } else { None };
    #[cfg(not(feature = "experimental-ai"))]
    let ai_user_home = None;
    #[cfg(feature = "experimental-ai")]
    let ai_gateway_hosts = gateway_hosts(&a.ai)?;
    #[cfg(not(feature = "experimental-ai"))]
    let ai_gateway_hosts = Vec::new();
    let opts = ScanOptions {
        ai_gateway_hosts,
        ai_user_home,
        exclude: a.exclude.clone(),
        include_default_excluded: a.include_vendored,
        now,
        honor_suppressions: !a.no_suppressions,
        syntax_analysis: !a.no_syntax,
        include_tfstate: a.include_tfstate,
        kms_exports: a.kms_export.clone(),
        ..Default::default()
    };
    let (result, ai_assets) = match (image, &a.path) {
        (Some(path), _) if ai => scan_image_ai(&path, &opts)?,
        (Some(path), _) => (oci::scan_image(&path, &opts)?, None),
        (None, Some(path)) if ai => scan_ai(path, &opts)?,
        (None, Some(path)) => (scan(path, &opts)?, None),
        (None, None) => (scan_kms_exports(&opts)?, None),
    };
    let subject = std::fs::canonicalize(&target)
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| target.display().to_string());
    let assessed = assess_all(result.findings, &policy);
    let policy_origin = super::policy_origin(a.policy.config.as_deref(), &target);
    let policy_source = policy_path.map(|p| p.display().to_string());
    let coverage = coverage(&a, &result.stats);
    let mut report = Report::new(
        subject,
        now.format(&Rfc3339)?,
        &policy,
        policy_source,
        assessed,
        serde_json::to_value(&result.stats)?,
        result.warnings,
    )
    .with_coverage(coverage)
    .with_policy_origin(policy_origin);
    let gate = gate(&a, &report)?;
    report = report.with_gate(gate);
    if let Some(assets) = ai_assets {
        report = report.with_ai_assets(assets);
    }
    #[cfg(feature = "experimental-ai")]
    if let Some(path) = &a.ai.aibom {
        let doc = if reproducible {
            aegisq_report::aibom::to_aibom_reproducible(&report)
        } else {
            aegisq_report::aibom::to_aibom(&report, &uuid::Uuid::new_v4().to_string())
        };
        super::write_out(path, &aegisq_report::pretty_json(&doc))?;
        eprintln!("wrote {}", path.display());
    }
    // The feed is a file only: `scan` never sends it anywhere.
    #[cfg(feature = "experimental-ai")]
    if let Some(path) = &a.ai.inventory_feed {
        super::write_out(path, &aegisq_report::feed::to_feed(&report, a.ai.feed_subject.as_deref()))?;
        eprintln!("wrote {} (inventory feed, experimental, UNREVIEWED)", path.display());
        if a.ai.feed_subject.is_none() {
            eprintln!(
                "aegisq: the inventory feed's subject is the scanned directory's or image's own name, which other \
                 repositories may share; give --feed-subject (for example $GITHUB_REPOSITORY) for a unique upsert key"
            );
        }
    }
    let code = emit(&report, &a.out, reproducible)?;
    let Some(c) = &report.coverage else { return Ok(code) };
    if !c.complete {
        let why: Vec<&str> = c.incomplete_because().collect();
        eprintln!("aegisq: incomplete scan, the evidence is inconclusive: {}", why.join("; "));
    }
    let Some(g) = &c.gate else { return Ok(code) };
    if g.tripped_by.iter().any(|t| t == INCOMPLETE_TRIP) && !a.fail_on_incomplete {
        eprintln!(
            "aegisq: --fail-on also fails an incomplete scan; --allow-incomplete exits 0 for advisory runs, \
             without making the scan complete"
        );
    }
    if g.outcome == GateOutcome::Inconclusive {
        eprintln!(
            "aegisq: --allow-incomplete: exit status 0 although the scan is incomplete; this is not a security \
             pass, and the report still says the evidence is inconclusive"
        );
    }
    Ok(if g.outcome == GateOutcome::Tripped { ExitCode::from(1) } else { code })
}

/// The `tripped_by` line of an incomplete scan.
const INCOMPLETE_TRIP: &str = "incomplete scan: the evidence is inconclusive";

/// What the scan analysed and left out, against the scope its flags
/// declare.
fn coverage(a: &ScanArgs, stats: &aegisq_discovery::ScanStats) -> Coverage {
    let mut statement = String::from("every file under the scan target");
    if a.include_vendored {
        statement.push_str(", dependency and build directories included and entered (--include-vendored)");
    } else {
        statement.push_str(", dependency and build directories included (not entered without --include-vendored)");
    }
    statement.push_str(", except: ");
    if !a.exclude.is_empty() {
        statement.push_str(&format!("paths matching --exclude ({}); ", a.exclude.join(", ")));
    }
    if !a.include_tfstate {
        statement.push_str("Terraform state (without --include-tfstate); ");
    }
    statement.push_str(
        "version-control and tool-cache directories; binaries and text in formats without rules; links and \
         special files. Analysed with the rules for source in ",
    );
    statement.push_str(&LANGUAGES_WITH_RULES.join(", "));
    statement.push_str(" and the configuration, manifest, certificate, key, binary and archive formats AegisQ reads");
    if a.no_syntax {
        statement.push_str(", line rules only (--no-syntax)");
    }
    statement.push('.');
    let scope = Scope {
        statement,
        include_vendored: a.include_vendored,
        exclude: a.exclude.clone(),
        include_tfstate: a.include_tfstate,
        syntax_analysis: !a.no_syntax,
        languages_with_rules: LANGUAGES_WITH_RULES.iter().map(|l| l.to_string()).collect(),
    };
    let (mut failures, mut exclusions, mut uncertain) = (Vec::new(), Vec::new(), Vec::new());
    for g in stats.coverage_gaps() {
        let item = CoverageItem { kind: g.kind.into(), count: g.count, detail: g.detail, declared_by: g.declared_by.map(Into::into) };
        match g.class {
            GapClass::Failure => failures.push(item),
            GapClass::ScopeExclusion => exclusions.push(item),
            GapClass::Uncertain => uncertain.push(item),
        }
    }
    let sites = stats
        .runtime_selections
        .iter()
        .map(|r| RuntimeSelection {
            kind: r.kind.into(),
            path: r.path.clone(),
            line: r.line,
            api: r.api.into(),
            evidence: r.evidence.clone(),
        })
        .collect();
    Coverage::new(scope, failures, exclusions).with_uncertainties(uncertain, sites)
}

/// The exit-status gate: `--fail-on` fails on findings at or above the
/// threshold and, unless `--allow-incomplete`, on an incomplete scan;
/// `--fail-on-incomplete` fails on an incomplete scan alone. Without either,
/// a scan is exploratory and never fails on what it found.
fn gate(a: &ScanArgs, report: &Report) -> Result<Gate> {
    let threshold = a.out.fail_on.as_deref().map(parse_priority).transpose()?;
    let fail_on_incomplete = (threshold.is_some() && !a.allow_incomplete) || a.fail_on_incomplete;
    let mut tripped_by = Vec::new();
    if let Some(t) = threshold {
        let hits = report.active().filter(|f| f.assessment.priority <= t).count();
        if hits > 0 {
            tripped_by.push(format!("{hits} finding(s) at or above '{}'", t.label()));
        }
    }
    if fail_on_incomplete && report.is_incomplete() {
        tripped_by.push(INCOMPLETE_TRIP.into());
    }
    let outcome = if threshold.is_none() && !a.fail_on_incomplete {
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
        allow_incomplete: a.allow_incomplete,
        outcome,
        tripped_by,
    })
}
