//! Cross-references of the privacy threat model (docs/PLAN_2.0.md,
//! W1-18d-review-designs).
//!
//! * The P-rows of `docs/design/privacy-threat-model.md` are numbered
//!   P1, P2, ... without gaps or duplicates, and the gap table G1, G2, ...
//!   likewise.
//! * Every P-row and gap a design under `docs/design/` cites exists. P0 to P3
//!   double as phase names (P0a, P2 attestation), so only P4 onward are
//!   checked by number; G0 is a gate, not a gap.
//! * The rows that rely on the parse-to-known-schema rule cite the row for
//!   unknown request fields (pre-review finding PR-arch-8).
//! * Every confirmed architecture and cryptographic-design finding of the W1
//!   AI-assisted pre-review is answered: it appears in the threat model's
//!   answer table and in at least one other design of this workstream.
//!
//! These read files only, so they give the same answer in every feature set.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const THREAT_MODEL: &str = "docs/design/privacy-threat-model.md";
const REVIEW: &str = "docs/review/w1-ai-prereview.md";
/// The designs W1-18d answers the pre-review in, besides the threat model.
const DESIGNS: &[&str] = &["docs/design/privacy-architecture.md", "docs/design/pseudonymization-dlp.md", "docs/design/vault-and-ledger.md"];

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn read(rel: &str) -> String {
    let path = repo().join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// The numbers of every table row whose first cell is `<prefix><digits>`.
fn row_ids(text: &str, prefix: char) -> Vec<u32> {
    text.lines()
        .filter_map(|line| {
            let cell = line.strip_prefix("| ")?.split(" |").next()?;
            cell.strip_prefix(prefix)?.parse().ok()
        })
        .collect()
}

/// The numbers of every `<prefix><digits>` token in `text` that stands alone:
/// not part of a longer word, not followed by a letter (P0a) or a hyphen.
fn refs(text: &str, prefix: char) -> BTreeSet<u32> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = BTreeSet::new();
    for i in 0..chars.len() {
        if chars[i] != prefix || (i > 0 && (chars[i - 1].is_alphanumeric() || chars[i - 1] == '-' || chars[i - 1] == '_')) {
            continue;
        }
        let digits: String = chars[i + 1..].iter().take_while(|c| c.is_ascii_digit()).collect();
        let next = chars.get(i + 1 + digits.len());
        if digits.is_empty() || next.is_some_and(|c| c.is_alphanumeric() || *c == '-' || *c == '_') {
            continue;
        }
        out.insert(digits.parse().unwrap());
    }
    out
}

/// P-row numbers that were never assigned. The synthesis pass of 2026-12-08
/// skipped P88; the threat model says so, and the number stays unused so a
/// citation of it is an error rather than a pointer to an unrelated row.
const UNUSED_ROWS: &[u32] = &[88];

fn assert_contiguous(what: &str, ids: &[u32], unused: &[u32]) {
    let set: BTreeSet<u32> = ids.iter().copied().collect();
    assert_eq!(set.len(), ids.len(), "{what}: duplicate ids in {ids:?}");
    let max = *set.iter().max().expect("no rows");
    let reused: Vec<u32> = unused.iter().copied().filter(|n| set.contains(n)).collect();
    assert!(reused.is_empty(), "{what}: numbers recorded as unused are rows again: {reused:?}");
    let missing: Vec<u32> = (1..=max).filter(|n| !set.contains(n) && !unused.contains(n)).collect();
    assert!(missing.is_empty(), "{what}: numbers missing below {max}: {missing:?}");
}

fn row<'a>(text: &'a str, id: &str) -> &'a str {
    let start = format!("| {id} |");
    text.lines().find(|l| l.starts_with(&start)).unwrap_or_else(|| panic!("no row {id}"))
}

#[test]
fn refs_find_standalone_ids_only() {
    let text = "threat rows P29, G14; P0a and P0b; (P17) SP80 P4-x G-SEC G0 P93.";
    assert_eq!(refs(text, 'P'), BTreeSet::from([29, 17, 93]));
    assert_eq!(refs(text, 'G'), BTreeSet::from([14, 0]));
}

#[test]
fn rows_and_gaps_are_numbered_without_holes() {
    let tm = read(THREAT_MODEL);
    assert_contiguous("P-rows", &row_ids(&tm, 'P'), UNUSED_ROWS);
    assert_contiguous("gaps", &row_ids(&tm, 'G'), &[]);
    for n in UNUSED_ROWS {
        assert!(tm.contains(&format!("P{n} is not used")), "the threat model must say that P{n} is not used");
    }
}

#[test]
fn every_cited_row_and_gap_exists() {
    let tm = read(THREAT_MODEL);
    let rows: BTreeSet<u32> = row_ids(&tm, 'P').into_iter().collect();
    let gaps: BTreeSet<u32> = row_ids(&tm, 'G').into_iter().collect();
    let entries = std::fs::read_dir(repo().join("docs/design")).unwrap();
    let mut bad = Vec::new();
    for entry in entries {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "md") {
            continue;
        }
        let mut text = std::fs::read_to_string(&path).unwrap();
        for n in UNUSED_ROWS {
            text = text.replace(&format!("P{n} is not used"), "");
        }
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        bad.extend(refs(&text, 'P').into_iter().filter(|n| *n >= 4 && !rows.contains(n)).map(|n| format!("{name}: P{n}")));
        bad.extend(refs(&text, 'G').into_iter().filter(|n| *n >= 1 && !gaps.contains(n)).map(|n| format!("{name}: G{n}")));
    }
    assert!(bad.is_empty(), "citations of rows or gaps that do not exist: {bad:?}");
}

#[test]
fn parse_to_schema_rows_cite_the_unknown_field_row() {
    let tm = read(THREAT_MODEL);
    let unknown = tm
        .lines()
        .find(|l| l.starts_with("| P") && l.contains("| Unknown or unparsed request fields"))
        .and_then(|l| l[2..].split(' ').next())
        .expect("no row for unknown request fields")
        .to_string();
    let n: u32 = unknown[1..].parse().unwrap();
    // P4 relies on parse-to-known-schema; P11 falls back on unknown-field
    // rejection. Both must point at the unknown-field row (PR-arch-8).
    for id in ["P4", "P11"] {
        let cited = refs(row(&tm, id), 'P');
        assert!(cited.contains(&n), "{id} must cite {unknown} (unknown request fields): {cited:?}");
    }
    assert!(!refs(row(&tm, "P4"), 'P').contains(&10), "P4 must not cite P10 (session attach)");
    assert!(!refs(row(&tm, "P11"), 'P').contains(&12), "P11 must not cite P12 (secrets at rest)");
}

/// The confirmed `PR-arch-N` and `PR-crypto-design-N` findings of the
/// pre-review, each with whether its location names only the threat model
/// (then the answer lives there alone, as for PR-arch-8).
fn confirmed_design_findings() -> Vec<(String, bool)> {
    let review = read(REVIEW);
    let confirmed = review.split("## Confirmed findings").nth(1).expect("no confirmed section");
    let confirmed = confirmed.split("\n## ").next().unwrap();
    let mut out = Vec::new();
    let mut lines = confirmed.lines();
    while let Some(line) = lines.next() {
        let Some(id) = line.strip_prefix("**").and_then(|l| l.split(':').next()) else { continue };
        if !(id.starts_with("PR-arch-") || id.starts_with("PR-crypto-design-")) {
            continue;
        }
        let location = lines.next().and_then(|l| l.strip_prefix("- Location: ")).unwrap_or_else(|| panic!("{id}: no location"));
        let only_threat_model = location.split([',', ';']).all(|part| {
            let part = part.trim();
            part.starts_with("privacy-threat-model.md") || part.starts_with(|c: char| c.is_ascii_digit())
        });
        out.push((id.to_string(), only_threat_model));
    }
    assert!(out.len() >= 11, "expected the 6 arch and 5 crypto-design findings, got {out:?}");
    out
}

/// True when `id` occurs in `text` not followed by another digit, so
/// PR-arch-1 does not match inside PR-arch-12.
fn mentions(text: &str, id: &str) -> bool {
    text.match_indices(id).any(|(i, _)| !text[i + id.len()..].starts_with(|c: char| c.is_ascii_digit()))
}

#[test]
fn every_confirmed_design_finding_is_answered() {
    let tm = read(THREAT_MODEL);
    let answers = tm.split("## Answers to the W1 pre-review").nth(1).expect("threat model has no answer section");
    let answers = answers.split("\n## ").next().unwrap();
    let designs: Vec<String> = DESIGNS.iter().map(|d| read(d)).collect();
    let mut missing = Vec::new();
    for (id, only_threat_model) in confirmed_design_findings() {
        let line = answers.lines().find(|l| l.starts_with(&format!("| {id} |")));
        match line {
            None => missing.push(format!("{id}: no row in the answer table")),
            Some(l) if !(l.contains("Answered") || l.contains("Open question")) => {
                missing.push(format!("{id}: row states neither 'Answered' nor 'Open question'"))
            }
            Some(_) => {}
        }
        if !only_threat_model && !designs.iter().any(|d| mentions(d, &id)) {
            missing.push(format!("{id}: not cited in {DESIGNS:?}"));
        }
    }
    assert!(missing.is_empty(), "pre-review findings without an answer:\n{}", missing.join("\n"));
}
