//! Terminal summary.

use crate::{pct, Report};
use aegisq_policy::Priority;
use std::fmt::Write;

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        s.chars().take(n.saturating_sub(1)).collect::<String>() + "…"
    }
}

/// Render a human-readable summary. `min` hides findings below a priority.
pub fn to_text(report: &Report, min: Priority) -> String {
    let s = &report.summary;
    let a = &report.assumptions;
    let mut o = String::new();
    let _ = writeln!(o, "AegisQ Discovery {} — {}", report.version, report.subject);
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
        report.policy_source.as_deref().unwrap_or("built-in defaults"),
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

    let shown: Vec<_> = report.active().filter(|f| f.assessment.priority <= min).collect();
    if shown.is_empty() {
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
                truncate(&f.finding.name(), 34),
                f.assessment.status.label(),
                p,
                f.finding.location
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
    if !report.warnings.is_empty() {
        let _ = writeln!(o, "\n  {} warnings during scan (see JSON output).", report.warnings.len());
    }
    o
}
