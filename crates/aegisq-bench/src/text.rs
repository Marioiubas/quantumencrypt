//! Plain-text rendering of a [`KatReport`](crate::kat::KatReport).

use crate::kat::{KatReport, Verdict};
use aegisq_core::untrusted::{safe_text, terminal_document};
use std::fmt::Write;

/// How much of a name or a message from a vector file, or of a file's path,
/// is shown.
const MAX_SHOWN: usize = 400;

/// Text from a vector file, a path or a provider, on one line and without
/// anything a terminal would act on. Not masked as a secret would be: the
/// bytes in it are published test values.
fn shown(s: &str) -> String {
    safe_text(s, MAX_SHOWN)
}

pub fn render(r: &KatReport) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "AegisQ Bench: NIST ACVP known-answer tests\n");
    let wn = r.providers.iter().map(|p| p.name.chars().count()).chain([11]).max().unwrap_or(11);
    for p in &r.providers {
        let _ = writeln!(o, "  provider  {:<wn$} {}", p.name, shown(&p.about));
    }
    for s in &r.vector_sets {
        let _ = writeln!(o, "  vectors   {:<26} {:>4} cases  {}", shown(&s.name), s.cases, shown(&s.source));
    }
    // Rows sorted by provider and operation, then parameter sets in natural
    // order (ML-KEM-512 before ML-KEM-1024).
    let mut rows: Vec<_> = r
        .summary()
        .into_iter()
        .map(|((prov, set, op, param), t)| {
            let label = shown(&format!("{} {op}", set.split(' ').next().unwrap_or("")));
            (prov, label, shown(&param), t)
        })
        .collect();
    rows.sort_by(|a, b| (&a.0, &a.1, a.2.len(), &a.2).cmp(&(&b.0, &b.1, b.2.len(), &b.2)));
    let wp = rows.iter().map(|r| r.0.len()).chain([8]).max().unwrap_or(8);
    let wl = rows.iter().map(|r| r.1.chars().count()).chain([9]).max().unwrap_or(9);
    let wm = rows.iter().map(|r| r.2.chars().count()).chain([10]).max().unwrap_or(10);
    let _ = writeln!(o, "\n  {:<wp$}  {:<wl$}  {:<wm$} {:>5} {:>5} {:>5}", "PROVIDER", "OPERATION", "PARAMETERS", "PASS", "FAIL", "SKIP");
    let mut reasons: Vec<(String, String)> = Vec::new();
    for (prov, label, param, t) in rows {
        let _ = writeln!(o, "  {prov:<wp$}  {label:<wl$}  {param:<wm$} {:>5} {:>5} {:>5}", t.pass, t.fail, t.skip);
        for why in t.skip_reasons {
            let entry = (format!("{prov}: {label}"), shown(&why));
            if !reasons.contains(&entry) {
                reasons.push(entry);
            }
        }
    }
    let t = r.totals();
    let _ = writeln!(o, "\n  {} passed, {} failed, {} skipped", t.pass, t.fail, t.skip);
    if !reasons.is_empty() {
        let _ = writeln!(o, "\n  Skipped (the provider's API cannot run these tests):");
        for (what, why) in reasons {
            let _ = writeln!(o, "    {what}: {why}");
        }
    }
    let failures: Vec<_> = r.failures().collect();
    if !failures.is_empty() {
        let _ = writeln!(o, "\n  Failures:");
        for f in failures.iter().take(50) {
            if let Verdict::Fail(d) = &f.verdict {
                let _ = writeln!(
                    o,
                    "    {} {} {} tg {} tc {}: {}",
                    f.provider,
                    shown(&f.vector_set),
                    shown(&f.parameter_set),
                    f.tg_id,
                    f.tc_id,
                    shown(d)
                );
            }
        }
        if failures.len() > 50 {
            let _ = writeln!(o, "    ... {} more (see --format json)", failures.len() - 50);
        }
    }
    let _ = writeln!(
        o,
        "\n  Known-answer tests show correct outputs for these inputs. They are not FIPS 140-3 validation and\n  say nothing about side channels."
    );
    terminal_document(o)
}
