//! Terminal summary.

use crate::{pct, Report, AI_LIMITS};
use aegisq_core::untrusted::{safe_text, MAX_MESSAGE};
use aegisq_policy::Priority;
use std::fmt::Write;

/// Runtime selections listed in text and Markdown; JSON has them all.
const SHOWN_SELECTIONS: usize = 20;

/// After the gate's outcome: the unresolved uses it did not evaluate, so
/// that a pass is never read as covering them.
pub(crate) fn unresolved_note(c: &crate::Coverage) -> String {
    match c.runtime_selections.len() {
        0 => String::new(),
        1 => "; 1 runtime-selected algorithm was not evaluated".into(),
        n => format!("; {n} runtime-selected algorithms were not evaluated"),
    }
}

/// Text from a scanned file or a server, for one line of a terminal.
fn clean(s: impl ToString) -> String {
    safe_text(&s.to_string(), MAX_MESSAGE)
}

/// Render a human-readable summary. `min` hides findings below a priority.
pub fn to_text(report: &Report, min: Priority) -> String {
    let s = &report.summary;
    let a = &report.assumptions;
    let mut o = String::new();
    let _ = writeln!(o, "AegisQ Discovery {} — {}", report.version, clean(&report.subject));
    let _ = writeln!(o);
    let _ = writeln!(
        o,
        "  {} findings   {} need action (quantum-vulnerable or classically broken)   {} post-quantum or hybrid",
        s.total, s.action_required, s.pq_safe
    );
    let _ = writeln!(
        o,
        "  critical {}   high {}   medium {}   low {}   info {}",
        s.count(Priority::Critical),
        s.count(Priority::High),
        s.count(Priority::Medium),
        s.count(Priority::Low),
        s.count(Priority::Info)
    );
    let _ = writeln!(
        o,
        "  Policy: {}. Defaults X = {} y data lifetime, Y = {} y migration, {} scope(s){}",
        clean(report.policy_source.as_deref().unwrap_or("built-in defaults")),
        a.data_lifetime_years,
        a.migration_years,
        a.scopes.len(),
        if a.crqc_cdf_is_illustrative_default {
            "; CRQC arrival curve is the ILLUSTRATIVE default (set your own in aegisq.toml)"
        } else {
            ""
        }
    );
    let _ = writeln!(o);

    if let Some(c) = &report.coverage {
        if c.complete {
            let _ = writeln!(
                o,
                "  Coverage: complete for the declared scope. Not complete detection: the rules find only the patterns they match."
            );
        } else {
            let _ = writeln!(
                o,
                "  INCOMPLETE SCAN (evidence: inconclusive): not everything in the declared scope was analysed, so a missing finding proves nothing about what was left out:"
            );
            for r in c.incomplete_because() {
                let _ = writeln!(o, "    - {}", clean(r));
            }
        }
        let _ = writeln!(o, "  Scope: {}", clean(&c.scope.statement));
        if !c.scope_exclusions.is_empty() {
            let _ = writeln!(o, "  Declared out of scope:");
            for x in &c.scope_exclusions {
                let _ = writeln!(o, "    - {} ({})", clean(&x.detail), clean(x.declared_by.as_deref().unwrap_or("declared")));
            }
        }
        if !c.uncertainties.is_empty() {
            let _ = writeln!(o, "  Unresolved (not findings; unknown, not safe):");
            for u in &c.uncertainties {
                let _ = writeln!(o, "    - {}", clean(&u.detail));
            }
            for r in c.runtime_selections.iter().take(SHOWN_SELECTIONS) {
                let _ = writeln!(o, "      {}:{}  {}", clean(&r.path), r.line, clean(&r.api));
            }
            if c.runtime_selections.len() > SHOWN_SELECTIONS {
                let _ = writeln!(o, "      ... and {} more (all in --format json)", c.runtime_selections.len() - SHOWN_SELECTIONS);
            }
        }
        if let Some(g) = &c.gate {
            let _ = writeln!(o, "  Gate: {}{}", g.outcome.label(), unresolved_note(c));
        }
        let _ = writeln!(o);
    }

    let shown: Vec<_> = report.active().filter(|f| f.assessment.priority <= min).collect();
    if shown.is_empty() && report.is_incomplete() {
        let _ = writeln!(o, "  No findings at or above '{}' in what was analysed.", min.label());
    } else if shown.is_empty() {
        let _ = writeln!(o, "  No findings at or above '{}'.", min.label());
    } else {
        let _ = writeln!(o, "  {:<9} {:>5}  {:<34} {:<20} {:>6}  LOCATION", "PRIORITY", "SCORE", "ASSET", "STATUS", "P(Z<H)");
        for f in &shown {
            let p = f.assessment.exposure.map(|e| pct(e.probability)).unwrap_or_else(|| "-".into());
            let _ = writeln!(
                o,
                "  {:<9} {:>5}  {:<34} {:<20} {:>6}  {}",
                f.assessment.priority.label(),
                f.assessment.score,
                safe_text(&f.finding.name(), 34),
                f.assessment.status.label(),
                p,
                clean(&f.finding.location)
            );
        }
    }
    let hidden = s.total - shown.len();
    if hidden > 0 {
        let _ = writeln!(o, "\n  {hidden} lower-priority findings hidden (use --min-priority info to show all).");
    }
    if s.suppressed > 0 {
        let _ = writeln!(o, "\n  {} finding(s) suppressed with aegisq:ignore (reasons in the JSON and Markdown reports).", s.suppressed);
    }
    if report.has_ai() {
        ai_section(&mut o, report);
    }
    if !report.warnings.is_empty() {
        let _ = writeln!(o, "\n  {} warnings during scan (see JSON output).", report.warnings.len());
    }
    o
}

/// The AI assets of `aegisq scan --ai`, then the limits of AI discovery,
/// which are printed even when nothing was found.
fn ai_section(o: &mut String, report: &Report) {
    let s = report.ai_summary.clone().unwrap_or_default();
    let _ = writeln!(o, "\n  AI assets (experimental, UNREVIEWED): {} found, {} suppressed", s.total, s.suppressed);
    let active: Vec<_> = report.ai_assets().iter().filter(|a| a.is_active()).collect();
    if !active.is_empty() {
        let _ = writeln!(o, "  {:<16} {:<34} {:<12} {:<6}  LOCATION", "KIND", "NAME", "PROVIDER", "CONF.");
        for a in active {
            let conf = match a.confidence {
                aegisq_core::Confidence::High => "high",
                aegisq_core::Confidence::Medium => "medium",
                aegisq_core::Confidence::Low => "low",
            };
            let _ = writeln!(
                o,
                "  {:<16} {:<34} {:<12} {:<6}  {}",
                a.kind.label(),
                safe_text(&a.name, 34),
                safe_text(a.provider.as_deref().unwrap_or("-"), 12),
                conf,
                clean(&a.location)
            );
        }
    }
    let _ = writeln!(o, "\n  Limits of AI discovery:");
    for l in AI_LIMITS {
        let _ = writeln!(o, "  - {l}");
    }
}
