//! `aegisq policy check`: evaluate a declarative rule file (docs/POLICY.md)
//! against an AegisQ JSON report or a CycloneDX 1.6 CBOM.
//!
//! The rule file is read (size-capped) and, with `--policy-sha256`, its
//! digest is checked before anything else is parsed or evaluated. Every
//! output names the rule file's SHA-256 and the evaluation date. Findings are
//! named by location, asset and fingerprint only: no evidence or notes from
//! the report reach the output. A CBOM without AegisQ's per-occurrence
//! identity is read best effort, and a note on stderr says so.
//!
//! A pass says that the scan looked and found nothing against the rules. So
//! the report of an incomplete scan fails the check, and a rule file pinned
//! with `--policy-sha256` is not evaluated with scopes that the scanned tree
//! declared itself, unless a flag accepts either.
//!
//! With the experimental-ai feature, the AI assets of a report written by
//! `aegisq scan --ai` are evaluated too: rules with AI keys match them, and
//! every AI credential is a violation of the built-in `aegisq.ai-credential`
//! (docs/POLICY.md, "AI assets"). Without it they are ignored, as in 1.0.

use super::{check_coverage, now_utc, parse_priority, read_capped, shown_path, write_out, MAX_REPORT_BYTES};
use aegisq_core::untrusted::{markdown_code, markdown_text, safe_text, sarif_text, terminal_document, MAX_MESSAGE};
use aegisq_policy::evidence::{Claims, OriginClaim};
use aegisq_policy::rules::{self, Entry, PolicyCheck, ReportInfo, State, AI_CREDENTIAL_RULE_ID, PRIVATE_KEY_RULE_ID};
use aegisq_policy::{PolicyOrigin, Priority};
use aegisq_report::diff::Snapshot;
use aegisq_report::pretty_json;
use anyhow::{bail, Context, Result};
use clap::ValueEnum;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(clap::Subcommand)]
pub enum PolicyCommand {
    /// Evaluate a policy rule file against an AegisQ JSON report or a CycloneDX 1.6 CBOM.
    Check(CheckArgs),
    /// Check a data-policy document (schema_version = 2) for errors and lapsed declarations (experimental, UNREVIEWED).
    #[cfg(feature = "experimental-data-policy")]
    Lint(super::policy_lint::LintArgs),
    /// Resolve a project data policy against its pinned org policy into the effective policy (experimental, UNREVIEWED).
    #[cfg(feature = "experimental-data-policy")]
    Resolve(super::policy_resolve::ResolveArgs),
    /// Replay decision fixtures against a data policy offline (experimental, UNREVIEWED).
    #[cfg(feature = "experimental-data-policy")]
    Test(super::policy_test::TestArgs),
}

#[derive(Clone, Copy, ValueEnum)]
pub enum CheckFormat {
    Text,
    Json,
    Sarif,
    Markdown,
}

#[derive(clap::Args)]
pub struct CheckArgs {
    /// AegisQ JSON report (from `scan --json` or `probe --json`) or CycloneDX 1.6 CBOM.
    report: PathBuf,
    /// Policy rule file (TOML, schema_version = 1; see docs/POLICY.md).
    #[arg(long)]
    policy: PathBuf,
    /// Evaluate deadlines as of this date (YYYY-MM-DD). Defaults to today (UTC).
    #[arg(long)]
    as_of: Option<String>,
    /// Exit with status 1 only for violations at or above this severity. Without it, any violation fails.
    /// The report of an incomplete scan always fails (see --allow-incomplete).
    #[arg(long)]
    fail_on: Option<String>,
    /// Do not fail because the report is from an incomplete scan: for advisory runs. The output still
    /// says that the result is inconclusive.
    #[arg(long)]
    allow_incomplete: bool,
    /// Refuse to run (exit 2) unless the rule file's SHA-256 is this (64 hex digits).
    #[arg(long)]
    policy_sha256: Option<String>,
    /// With --policy-sha256, also evaluate rules with a `scope` when the scopes come from an aegisq.toml
    /// in the scanned tree. Whoever can change that tree then decides what these rules match.
    #[arg(long)]
    trust_scanned_scopes: bool,
    /// Refuse (exit 2) a report that is older than this many days on the --as-of date (or today), by the
    /// time that the report itself gives.
    #[arg(long, value_name = "DAYS")]
    max_age: Option<u32>,
    /// Refuse (exit 2) a report of another subject, as given to `scan --subject`.
    #[arg(long, value_name = "NAME")]
    subject: Option<String>,
    /// Output format.
    #[arg(long, short, value_enum, default_value = "text")]
    format: CheckFormat,
    /// Write the output to this file instead of stdout.
    #[arg(long, short)]
    output: Option<PathBuf>,
}

pub fn run(cmd: PolicyCommand) -> Result<ExitCode> {
    match cmd {
        PolicyCommand::Check(a) => check(a),
        #[cfg(feature = "experimental-data-policy")]
        PolicyCommand::Lint(a) => super::policy_lint::run(a),
        #[cfg(feature = "experimental-data-policy")]
        PolicyCommand::Resolve(a) => super::policy_resolve::run(a),
        #[cfg(feature = "experimental-data-policy")]
        PolicyCommand::Test(a) => super::policy_test::run(a),
    }
}

fn check(a: CheckArgs) -> Result<ExitCode> {
    // Usage errors first, then the rule file (and its pin), and only then the
    // report: a pin mismatch stops the run before anything is evaluated.
    let fail_on = a.fail_on.as_deref().map(parse_priority).transpose()?;
    let as_of = match &a.as_of {
        Some(s) => rules::parse_date(s).map_err(|e| anyhow::anyhow!("--as-of: {e}"))?,
        None => now_utc().date(),
    };
    a.subject.as_deref().map_or(Ok(()), super::check_subject)?;
    let ruleset =
        rules::read_file(&a.policy, a.policy_sha256.as_deref()).with_context(|| format!("policy rule file {}", shown_path(&a.policy)))?;
    let bytes = read_capped(&a.report, MAX_REPORT_BYTES)?;
    let snapshot = super::parse_snapshot(&a.report, &bytes)?;
    let expected = expected(&a, &snapshot, as_of)?;
    let claims = Claims::read(&bytes, snapshot.findings.len());
    // What the result does not say of itself goes to stderr and into the
    // output, whatever its format: a stored result has no stderr (U9b-3).
    let mut limits: Vec<String> = Vec::new();
    if snapshot.best_effort {
        limits.push(
            "the report is a CBOM without AegisQ's per-occurrence identity; its findings were read best effort \
             (classified by this AegisQ, assessed with the default assumptions, usage unknown)"
                .into(),
        );
    }
    // What the CBOM reader left out, so a gate never passes silently on an
    // input it read only in part (AQ-06).
    limits.extend(snapshot.notes.iter().cloned());
    limits.extend(claims.contradictions.iter().cloned());
    for l in &limits {
        eprintln!("aegisq: note: {}: {l}", shown_path(&a.report));
    }

    for w in check_scopes(&a, &ruleset, &snapshot, &claims)? {
        eprintln!("aegisq: warning: {w}");
        limits.push(w);
    }

    #[cfg(feature = "experimental-ai")]
    let ai_assets = ai_assets(&a.report, &bytes, &ruleset)?;
    #[cfg(feature = "experimental-ai")]
    let evaluation = rules::evaluate_with_ai(&ruleset, &snapshot.findings, ai_assets.as_deref(), as_of)?;
    #[cfg(not(feature = "experimental-ai"))]
    let evaluation = rules::evaluate(&ruleset, &snapshot.findings, as_of)?;
    let report = ReportInfo {
        subject: snapshot.subject,
        generated: snapshot.generated,
        version: snapshot.version,
        coverage: snapshot.coverage,
        policy_origin: snapshot.policy_origin,
    };
    for (id, hint) in &evaluation.partly {
        eprintln!("aegisq: warning: a part of rule {id} matches nothing: {hint}");
    }
    let mut doc = PolicyCheck::new(&ruleset, Some(a.policy.display().to_string()), report, evaluation, fail_on);
    doc.warnings.extend(limits);
    // The other two have a line of its own for it.
    if matches!(a.format, CheckFormat::Json | CheckFormat::Sarif) && (a.max_age.is_none() || a.subject.is_none()) {
        doc.warnings.push(expected.clone());
    }
    #[cfg(feature = "experimental-ai")]
    {
        doc.ai_evaluated = ai_assets.is_some();
    }

    let out = match a.format {
        CheckFormat::Text => terminal_document(to_text(&doc, &expected)),
        CheckFormat::Json => doc.to_json(),
        CheckFormat::Sarif => pretty_json(&to_sarif(&doc)),
        CheckFormat::Markdown => terminal_document(to_markdown(&doc, &expected)),
    };
    match &a.output {
        Some(p) => write_out(p, &out)?,
        None => print!("{out}"),
    }

    let conclusive = check_coverage(&shown_path(&a.report), doc.report.coverage.as_ref(), a.allow_incomplete, "`policy check`");
    for r in doc.unmatched_rules.iter().filter(|r| r.hint.is_some()) {
        eprintln!("aegisq: warning: rule {} matched nothing: {}", r.id, r.hint.as_deref().unwrap_or_default());
    }
    let hits = doc.gate_hits();
    if hits > 0 {
        let at = fail_on.map(|p| format!(" at or above '{}'", p.label())).unwrap_or_default();
        eprintln!("aegisq: {hits} policy violation(s){at}");
    }
    Ok(if hits > 0 || !conclusive { ExitCode::from(1) } else { ExitCode::SUCCESS })
}

/// `--max-age` and `--subject` (V11-10): an old report, or one of another
/// system, passes as well as the right one. Returns what the text outputs say
/// about it. Both are what the report says of itself: whoever writes it can
/// write another time, so this stops a mistake and not a forger.
fn expected(a: &CheckArgs, report: &Snapshot, as_of: time::Date) -> Result<String> {
    let input = shown_path(&a.report);
    if let Some(days) = a.max_age {
        // In UTC a time at the edge of the calendar can be outside of it.
        let made = time::OffsetDateTime::parse(&report.generated, &time::format_description::well_known::Rfc3339)
            .ok()
            .and_then(|t| t.checked_to_offset(time::UtcOffset::UTC))
            .ok_or_else(|| anyhow::anyhow!("{input} gives no time in RFC 3339 form that can be used, so --max-age cannot be checked"))?
            .date();
        let age = (as_of - made).whole_days();
        if age > i64::from(days) {
            bail!("{input} is of {made}, {age} days before {as_of}: older than --max-age {days} accepts");
        }
        // A day for clocks and time zones.
        if age < -1 {
            bail!("{input} is of {made}, after {as_of}: --max-age cannot be checked against a time that is still to come");
        }
    }
    if let Some(name) = &a.subject {
        if report.from_cbom.subject_altered || report.subject != *name {
            bail!("{input} is not a report of the subject that --subject names");
        }
    }
    let age = a.max_age.map(|d| format!("the report says that it is at most {d} day(s) old"));
    let subject = a.subject.as_ref().map(|_| "its subject is the one that --subject names".to_string());
    Ok(match (age, subject) {
        (Some(a), Some(s)) => format!("{a}, and {s}"),
        (Some(a), None) => format!("{a}; its subject was not checked (--subject)"),
        (None, Some(s)) => format!("{s}; its age was not checked (--max-age)"),
        (None, None) => "the age of the report and its subject were not checked (--max-age, --subject)".into(),
    })
}

/// A rule's `scope` selects findings by the name that an `aegisq.toml` gave
/// to their path. When that file is part of the scanned tree, a change under
/// review can move its own files into a waived scope, or out of a denied
/// one, and a pin on the rule file does not notice. So with a pin such rules
/// are not evaluated unless the user accepts it, and neither when the report
/// does not say where its scopes come from (U9b-2).
///
/// Deleting the file, or the scope, turns the same rules off without any
/// scope to distrust, so with a pin a scope that the scan did not have is an
/// error too, and no flag accepts it (U9b-1). Returns the warnings.
fn check_scopes(a: &CheckArgs, rules: &rules::RuleSet, report: &Snapshot, claims: &Claims) -> Result<Vec<String>> {
    let scoped = rules.scoped_rules();
    let (Some(first), pinned) = (scoped.first(), a.policy_sha256.is_some()) else { return Ok(Vec::new()) };
    let which = |first: &str, n: usize, one: &str, many: &str| match n {
        1 => format!("rule {first} {one}"),
        n => format!("rule {first} and {} more {many}", n - 1),
    };
    let select = which(first, scoped.len(), "selects", "select");
    let mut warnings = Vec::new();
    let used: BTreeSet<&str> = report.findings.iter().filter_map(|f| f.assessment.scope.as_deref()).collect();
    let listed = claims.scopes.iter().flatten().map(String::as_str);
    let names: Vec<&str> = used.into_iter().chain(listed).collect::<BTreeSet<_>>().into_iter().collect();
    let input = shown_path(&a.report);
    let distrust = pinned && !a.trust_scanned_scopes;
    let accept = "Scan with --config and a file from outside the tree, or accept it with --trust-scanned-scopes";
    match claims.origin {
        OriginClaim::Known(PolicyOrigin::ScannedTree) if distrust => bail!(
            "{select} findings by scope, and the scopes of {input} come from an aegisq.toml in the scanned tree, which \
             --policy-sha256 does not cover: whoever can change that tree decides what these rules match. {accept}"
        ),
        // In the output already, by `PolicyCheck::new`.
        OriginClaim::Known(PolicyOrigin::ScannedTree) => eprintln!(
            "aegisq: warning: {select} findings by scope, and the scopes come from an aegisq.toml in the scanned tree: \
             whoever can change that tree decides what these rules match"
        ),
        OriginClaim::Known(_) => {}
        OriginClaim::Unknown if distrust => bail!(
            "{select} findings by scope, and {input} names an origin of its scopes that this AegisQ does not know, so the \
             scanned tree may have declared them itself, which --policy-sha256 does not cover. {accept}"
        ),
        OriginClaim::Unknown => warnings.push(format!(
            "{select} findings by scope, and the report names an origin of its scopes that this AegisQ does not know: the \
             scanned tree may have declared them itself"
        )),
        OriginClaim::Absent if names.is_empty() => {}
        OriginClaim::Absent if distrust => bail!(
            "{select} findings by scope, and {input} does not say where its scopes come from (written before AegisQ 1.1 or \
             by another tool), so the scanned tree may have declared them itself, which --policy-sha256 does not cover. {accept}"
        ),
        OriginClaim::Absent => warnings.push(format!(
            "{select} findings by scope, and the report does not say where its scopes come from (written before AegisQ 1.1 \
             or by another tool)"
        )),
    }

    let undefined = rules.undefined_scopes(&names)?;
    let Some(first) = undefined.first() else { return Ok(warnings) };
    let select = which(first, undefined.len(), "selects findings by a scope", "select findings by scopes");
    // A CBOM does not list the scopes of its scan, only those with a finding.
    // One scanned with a file may have had the scope; without a file, not.
    let known = claims.scopes.is_some() || claims.origin == OriginClaim::Absent;
    if known && pinned {
        bail!(
            "{select} that the scan of {input} did not have, so nothing could match. Was the scope, or the aegisq.toml that \
             declares it, removed or renamed? Scan with --config and a file that declares it, or leave the rule out of the \
             pinned rule file"
        );
    }
    let had =
        if known { "that the scan did not have" } else { "that no finding of the CBOM is in; it does not say whether the scan had it" };
    warnings.push(format!("{select} {had}, so nothing could match"));
    Ok(warnings)
}

/// The AI assets of a native report (`aegisq scan --ai`), or `None` when the
/// report has none (a report without `--ai`, or a CBOM). Their fingerprints
/// are recomputed, as findings' are. A malformed `ai_assets` array is an
/// error (exit 2), never skipped: the credential rule must not be bypassed
/// by a report it cannot read.
#[cfg(feature = "experimental-ai")]
fn ai_assets(path: &std::path::Path, bytes: &[u8], rules: &rules::RuleSet) -> Result<Option<Vec<aegisq_core::AiAsset>>> {
    #[derive(serde::Deserialize)]
    struct AiOnly {
        #[serde(default)]
        ai_assets: Option<Vec<aegisq_core::AiAsset>>,
    }
    // serde's own message quotes the value it did not expect.
    let unread =
        |e: serde_json::Error| anyhow::anyhow!("{}: ai_assets cannot be read: {}", shown_path(path), aegisq_report::json_error(&e));
    if aegisq_policy::Document::of(bytes).map_err(unread)? == aegisq_policy::Document::Cbom {
        if rules.uses_ai() {
            eprintln!("aegisq: note: {} is a CBOM, which carries no AI assets; the AI rules matched nothing", shown_path(path));
        }
        return Ok(None);
    }
    let doc: AiOnly = serde_json::from_slice(bytes).map_err(unread)?;
    let Some(mut assets) = doc.ai_assets else {
        if rules.uses_ai() {
            eprintln!(
                "aegisq: note: {} has no AI assets (it was not written by `aegisq scan --ai`); the AI rules matched nothing",
                shown_path(path)
            );
        }
        return Ok(None);
    };
    eprintln!("aegisq: AI assets are evaluated (experimental, UNREVIEWED): every AI credential is a violation of {AI_CREDENTIAL_RULE_ID}");
    aegisq_core::ai::assign_fingerprints(&mut assets);
    Ok(Some(assets))
}

// ---------------------------------------------------------------------------
// Rendering

/// Untrusted text on one line of the text output.
fn plain(s: &str) -> String {
    safe_text(s, MAX_MESSAGE)
}

fn location(e: &Entry) -> String {
    match e.finding.line {
        Some(l) => format!("{}:{l}", e.finding.path),
        None => e.finding.path.clone(),
    }
}

fn title(doc: &PolicyCheck) -> String {
    doc.policy.name.clone().or_else(|| doc.policy.path.clone()).unwrap_or_else(|| "policy".into())
}

fn result_line(doc: &PolicyCheck) -> String {
    let s = &doc.summary;
    let counts: Vec<String> = ["critical", "high", "medium", "low", "info"]
        .iter()
        .map(|k| format!("{k} {}", s.by_severity.get(*k).copied().unwrap_or(0)))
        .collect();
    let incomplete = doc.report.coverage.as_ref().is_some_and(|c| !c.complete);
    let verdict = match (doc.gate_hits() > 0, incomplete) {
        (true, false) => "FAILED",
        (true, true) => "FAILED (and the scan was incomplete)",
        (false, true) => "INCONCLUSIVE, incomplete scan",
        (false, false) => "passed",
    };
    let gate = doc.fail_on.map(|p| format!(" (--fail-on {})", p.label())).unwrap_or_default();
    format!("{verdict}{gate}: {} violation(s) ({})", s.violations, counts.join(", "))
}

/// Rules that matched nothing listed in the text output; the other formats
/// list them all.
const MAX_UNMATCHED_SHOWN: usize = 20;

const SECTIONS: [(State, &str); 4] = [
    (State::Violation, "Violations"),
    (State::Pending, "Pending (deadline not reached)"),
    (State::Waived, "Waived"),
    (State::Suppressed, "Suppressed (aegisq:ignore)"),
];

fn note(e: &Entry) -> String {
    match e.state {
        State::Pending => format!("after {}", e.deadline.as_deref().unwrap_or("?")),
        State::Waived => format!("waived by {}", e.waived_by.as_deref().unwrap_or("?")),
        State::Suppressed => match e.suppression_reason.as_deref() {
            Some(r) if !r.is_empty() => format!("reason: {r}"),
            _ => "no reason given".into(),
        },
        State::Violation => e.deadline.as_deref().map(|d| format!("deadline {d} passed")).unwrap_or_default(),
    }
}

fn to_text(doc: &PolicyCheck, expected: &str) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "AegisQ {} policy check: {}", doc.version, plain(&title(doc)));
    let _ = writeln!(o);
    let _ = writeln!(o, "  policy    {}", plain(doc.policy.path.as_deref().unwrap_or("-")));
    let _ = writeln!(o, "  sha256    {}", doc.policy.sha256);
    let builtin =
        if doc.ai_evaluated { format!("{PRIVATE_KEY_RULE_ID} and {AI_CREDENTIAL_RULE_ID}") } else { PRIVATE_KEY_RULE_ID.to_string() };
    let _ = writeln!(o, "  rules     {} (and the built-in {builtin})", doc.policy.rules.len());
    let _ = writeln!(o, "  report    {} ({})", plain(&doc.report.subject), plain(&doc.report.generated));
    let _ = writeln!(o, "            {expected}");
    let _ = writeln!(o, "  as of     {}", doc.as_of);
    let _ = writeln!(o, "  result    {}", result_line(doc));
    let s = &doc.summary;
    let _ = writeln!(o, "\n  violations {}   pending {}   waived {}   suppressed {}", s.violations, s.pending, s.waived, s.suppressed);
    for w in &doc.warnings {
        let _ = writeln!(o, "\n  WARNING: {}", plain(w));
    }
    for (state, heading) in SECTIONS {
        let items: Vec<&Entry> = doc.entries.iter().filter(|e| e.state == state).collect();
        if items.is_empty() {
            continue;
        }
        let _ = writeln!(o, "\n  {} ({})", heading.to_uppercase(), items.len());
        let _ = writeln!(o, "  {:<9} {:<32} {:<24} LOCATION", "SEVERITY", "RULE", "ASSET");
        for e in items {
            let asset = plain(&e.finding.asset);
            let asset = if asset.chars().count() > 24 { asset.chars().take(23).collect::<String>() + "…" } else { asset };
            let n = note(e);
            let n = if n.is_empty() { String::new() } else { format!("  [{}]", plain(&n)) };
            let _ = writeln!(o, "  {:<9} {:<32} {:<24} {}{n}", e.severity.label(), e.rule_id, asset, plain(&location(e)));
        }
    }
    if !doc.unmatched_rules.is_empty() {
        let n = doc.unmatched_rules.len();
        let mut ids: Vec<&str> = doc.unmatched_rules.iter().take(MAX_UNMATCHED_SHOWN).map(|r| r.id.as_str()).collect();
        let more = format!("and {} more", n.saturating_sub(MAX_UNMATCHED_SHOWN));
        if n > MAX_UNMATCHED_SHOWN {
            ids.push(&more);
        }
        let _ = writeln!(o, "\n  RULES THAT MATCHED NOTHING ({n})\n  {}", ids.join(", "));
        let _ = writeln!(o, "  Check their scope, paths and match if you expected a finding.");
    }
    o
}

fn to_markdown(doc: &PolicyCheck, expected: &str) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "# Policy check: {}\n", markdown_text(&doc.report.subject));
    let _ = writeln!(o, "| | |\n|---|---|");
    let _ = writeln!(o, "| Rule set | {} |", markdown_text(&title(doc)));
    let _ = writeln!(o, "| Rule file | {} |", markdown_code(doc.policy.path.as_deref().unwrap_or("-")));
    let _ = writeln!(o, "| Rule file SHA-256 | `{}` |", doc.policy.sha256);
    let _ = writeln!(o, "| Report | {} ({}) |", markdown_text(&doc.report.subject), markdown_text(&doc.report.generated));
    let _ = writeln!(o, "| As of | {} |", doc.as_of);
    let _ = writeln!(o, "| Result | {} |", markdown_text(&result_line(doc)));
    let s = &doc.summary;
    let _ = writeln!(o, "\n{} violation(s), {} pending, {} waived, {} suppressed.\n", s.violations, s.pending, s.waived, s.suppressed);
    for w in &doc.warnings {
        let _ = writeln!(o, "**Warning:** {}\n", markdown_text(w));
    }
    for (state, heading) in SECTIONS {
        let items: Vec<&Entry> = doc.entries.iter().filter(|e| e.state == state).collect();
        if items.is_empty() {
            continue;
        }
        let _ = writeln!(o, "## {heading} ({})\n", items.len());
        let _ = writeln!(o, "| Severity | Rule | Asset | Location | Note |\n|---|---|---|---|---|");
        for e in items {
            let _ = writeln!(
                o,
                "| {} | `{}` | {} | {} | {} |",
                e.severity.label(),
                e.rule_id,
                markdown_text(&e.finding.asset),
                markdown_code(&location(e)),
                markdown_text(&note(e))
            );
        }
        let _ = writeln!(o);
    }
    if !doc.unmatched_rules.is_empty() {
        let ids: Vec<String> = doc.unmatched_rules.iter().map(|r| format!("`{}`", r.id)).collect();
        let _ = writeln!(o, "## Rules that matched nothing ({})\n\n{}.\n", ids.len(), ids.join(", "));
        let _ = writeln!(o, "For a rule you expected to match, check its `scope`, `paths` and `match`.\n");
    }
    let _ = writeln!(o, "## Rules\n");
    let _ = writeln!(o, "| Rule | Action | Severity | Date | Description | Source |\n|---|---|---|---|---|---|");
    let _ = writeln!(
        o,
        "| `{PRIVATE_KEY_RULE_ID}` | deny | critical | | {} | built in |",
        markdown_text(PolicyCheck::private_key_rule_description())
    );
    if doc.ai_evaluated {
        let _ = writeln!(
            o,
            "| `{AI_CREDENTIAL_RULE_ID}` | deny | high | | {} | built in |",
            markdown_text(PolicyCheck::ai_credential_rule_description())
        );
    }
    for r in &doc.policy.rules {
        let action = match r.action {
            rules::Action::Deny => "deny",
            rules::Action::Waive => "waive",
        };
        let date = match (&r.after, &r.until) {
            (Some(a), _) => format!("after {a}"),
            (None, Some(u)) => format!("until {u}"),
            _ => String::new(),
        };
        let source = r.source.as_deref().map(|u| format!("<{}>", u.replace('|', "%7C"))).unwrap_or_default();
        let _ = writeln!(
            o,
            "| `{}` | {action} | {} | {date} | {} | {source} |",
            r.id,
            r.severity.map(|p| p.label()).unwrap_or(""),
            markdown_text(&r.description),
        );
    }
    let _ = writeln!(o, "\n## How to read this\n");
    let _ = writeln!(
        o,
        "- A *violation* is a finding a deny rule matches after the rule's deadline. *Pending* matches become violations once the deadline passes.\n\
         - Rules are the organisation's own; AegisQ only evaluates them. A passing check covers what the scan found, not cryptography it could not see, and is not a legal or regulatory assessment.\n\
         - Private-key findings are always a violation of `{PRIVATE_KEY_RULE_ID}`; no rule, date or suppression waives them.\n\
         - The rule file SHA-256 identifies the exact rules evaluated; pin it with `--policy-sha256`.\n\
         - Which report was checked: {expected}. Time and subject are what the report says of itself."
    );
    if doc.ai_evaluated {
        let _ = writeln!(
            o,
            "- AI assets were evaluated (experimental, UNREVIEWED). AI discovery is heuristic static detection: a passing check \
             does not show that no AI is used or that nothing bypasses a gateway. Every AI credential is a violation of \
             `{AI_CREDENTIAL_RULE_ID}` unless a dated path waiver names it."
        );
    }
    o
}

fn sarif_level(p: Priority) -> &'static str {
    match p {
        Priority::Critical | Priority::High => "error",
        Priority::Medium => "warning",
        _ => "note",
    }
}

/// SARIF 2.1.0: one result per violation, waived match (as an `external`
/// suppression) and suppressed match (`inSource`). Pending matches are not
/// results until their deadline passes.
fn to_sarif(doc: &PolicyCheck) -> Value {
    let mut rules: Vec<Value> = vec![json!({
        "id": PRIVATE_KEY_RULE_ID,
        "shortDescription": {"text": PolicyCheck::private_key_rule_description()},
        "properties": {"severity": "critical"},
    })];
    if doc.ai_evaluated {
        rules.push(json!({
            "id": AI_CREDENTIAL_RULE_ID,
            "shortDescription": {"text": PolicyCheck::ai_credential_rule_description()},
            "properties": {"severity": "high"},
        }));
    }
    for r in doc.policy.rules.iter().filter(|r| r.action == rules::Action::Deny) {
        let mut rule = json!({
            "id": r.id,
            "shortDescription": {"text": sarif_text(&r.description)},
            "properties": {"severity": r.severity.map(|p| p.label())},
        });
        if let Some(u) = &r.source {
            rule["helpUri"] = Value::String(u.clone());
        }
        if let Some(a) = &r.after {
            rule["properties"]["after"] = Value::String(a.clone());
        }
        rules.push(rule);
    }
    let index: HashMap<&str, usize> = rules.iter().enumerate().filter_map(|(i, r)| Some((r["id"].as_str()?, i))).collect();

    let results: Vec<Value> = doc
        .entries
        .iter()
        .filter(|e| e.state != State::Pending)
        .filter_map(|e| {
            let rule_index = *index.get(&*e.rule_id)?;
            let mut physical = json!({"artifactLocation": {"uri": e.finding.path}});
            if let Some(l) = e.finding.line {
                physical["region"] = json!({"startLine": l});
            }
            let mut text = format!("{}: {} ({})", sarif_text(&e.description), sarif_text(&e.finding.asset), e.finding.status.label());
            if let Some(d) = &e.deadline {
                let _ = write!(text, "; deadline {d}");
            }
            text.push('.');
            let mut result = json!({
                "ruleId": e.rule_id,
                "ruleIndex": rule_index,
                "level": sarif_level(e.severity),
                "message": {"text": text},
                "locations": [{"physicalLocation": physical}],
                "partialFingerprints": {"aegisqFindingHash/v1": e.finding.fingerprint},
                "properties": {"severity": e.severity.label(), "state": e.state.label()},
            });
            match e.state {
                State::Waived => {
                    let by = e.waived_by.as_deref().unwrap_or("");
                    result["suppressions"] = json!([{"kind": "external", "justification": format!("waived by policy rule {by}")}]);
                }
                State::Suppressed => {
                    let reason = e.suppression_reason.as_deref().unwrap_or("");
                    result["suppressions"] = json!([{"kind": "inSource", "justification": plain(reason)}]);
                }
                _ => {}
            }
            Some(result)
        })
        .collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "AegisQ policy check",
                "version": doc.version,
                "informationUri": "https://github.com/marioiubas/quantumencrypt",
                "rules": rules,
            }},
            "properties": {
                "policySha256": doc.policy.sha256,
                "policyName": doc.policy.name,
                "asOf": doc.as_of,
                "passed": doc.passed,
                "reportCoverage": doc.report.coverage,
                "warnings": doc.warnings,
                "rulesWithoutMatch": doc.unmatched_rules.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            },
            "results": results,
        }],
    })
}
