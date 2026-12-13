//! Shape of the P0a design remediation (docs/PLAN_2.0.md, workstreams
//! P0A-R-tls and the P0A-R-* workstreams after it).
//!
//! * Every finding of the owner's P0a design review input that has an entry in
//!   `docs/review/P0A_REMEDIATION_MATRIX.md` carries all five fields the plan
//!   asks for: an evidence reference (a file with a line or section), a
//!   proposed correction, an acceptance test, remaining assumptions and the
//!   status "proposed, awaiting human review". No entry is marked approved: an
//!   agent-written remediation never approves anything.
//! * The TLS findings TLS-01 to TLS-04 all have entries (P0A-R-tls).
//! * Every row of a standards table in the matrix states whether it was
//!   verified against a primary source, and a verified row names a section.
//! * The TLS design (privacy-architecture.md section 11) answers each TLS
//!   finding, has a connection state machine, and the threat model has rows
//!   that cite them.
//!
//! These read files only, so they give the same answer in every feature set.

use std::path::{Path, PathBuf};

const MATRIX: &str = "docs/review/P0A_REMEDIATION_MATRIX.md";
const REVIEW: &str = "docs/review/p0a-owner-design-review-2026-12-13.md";
const ARCH: &str = "docs/design/privacy-architecture.md";
const THREAT_MODEL: &str = "docs/design/privacy-threat-model.md";

const FIELDS: &[&str] = &["Evidence", "Proposed correction", "Acceptance test", "Remaining assumptions", "Status"];
const STATUS: &str = "proposed, awaiting human review";
const TLS_FINDINGS: &[&str] = &["TLS-01", "TLS-02", "TLS-03", "TLS-04"];

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn read(rel: &str) -> String {
    let path = repo().join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// A finding id such as `TLS-01` or `VK-07`: upper-case letters, a hyphen and
/// two digits.
fn is_finding_id(s: &str) -> bool {
    let Some((prefix, num)) = s.split_once('-') else { return false };
    !prefix.is_empty() && prefix.chars().all(|c| c.is_ascii_uppercase()) && num.len() == 2 && num.chars().all(|c| c.is_ascii_digit())
}

/// The finding entries of the matrix: each `### <ID>: title` heading with the
/// text up to the next heading of level 1 to 3.
fn entries(text: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut current: Option<(String, String)> = None;
    for line in text.lines() {
        let heading = line.starts_with("# ") || line.starts_with("## ") || line.starts_with("### ");
        if heading {
            out.extend(current.take());
            if let Some(rest) = line.strip_prefix("### ") {
                let id = rest.split(':').next().unwrap_or("").trim();
                if is_finding_id(id) {
                    current = Some((id.to_string(), String::new()));
                }
            }
            continue;
        }
        if let Some((_, body)) = current.as_mut() {
            body.push_str(line);
            body.push('\n');
        }
    }
    out.extend(current);
    out
}

/// The text of the field `**<name>:** text` in an entry body, up to the next
/// field.
fn field<'a>(body: &'a str, name: &str) -> Option<&'a str> {
    let marker = format!("**{name}:**");
    let start = body.find(&marker)? + marker.len();
    let rest = &body[start..];
    let end = rest.find("\n**").unwrap_or(rest.len());
    Some(rest[..end].trim())
}

/// True if `text` names a file of the repository together with a line or a
/// section of it.
fn cites_location(text: &str) -> bool {
    let names_file = [".md", ".rs", ".toml"].iter().any(|ext| text.contains(ext));
    let names_place = text.contains("section") || text.contains("line") || text.contains("lines");
    names_file && names_place
}

#[test]
fn finding_ids_are_recognised() {
    assert!(is_finding_id("TLS-01"));
    assert!(is_finding_id("VK-07"));
    assert!(!is_finding_id("TLS-1"));
    assert!(!is_finding_id("P0A-R-tls"));
    assert!(!is_finding_id("tls-01"));
    let sample = "# M\n## TLS\n### TLS-01: x\n**Evidence:** a\nb\n**Status:** s\n### Not-a-finding\n### PS-02: y\nz\n";
    let e = entries(sample);
    assert_eq!(e.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(), ["TLS-01", "PS-02"]);
    assert_eq!(field(&e[0].1, "Evidence"), Some("a\nb"));
    assert_eq!(field(&e[0].1, "Status"), Some("s"));
    assert!(cites_location("privacy-architecture.md section 11"));
    assert!(cites_location("crates/aegisq-probe/src/tls.rs lines 70 to 117"));
    assert!(!cites_location("the probe"));
}

#[test]
fn every_matrix_entry_has_the_five_fields_and_is_not_approved() {
    let matrix = read(MATRIX);
    let review = read(REVIEW);
    let found = entries(&matrix);
    assert!(!found.is_empty(), "the matrix has no finding entries");
    let mut bad = Vec::new();
    for (id, body) in &found {
        assert!(
            review.contains(&format!("**{id} (")) || review.contains(&format!("| {id} |")),
            "{id} is not a finding of the review input"
        );
        for name in FIELDS {
            match field(body, name) {
                None => bad.push(format!("{id}: no {name}")),
                Some("") => bad.push(format!("{id}: empty {name}")),
                Some(_) => {}
            }
        }
        if let Some(status) = field(body, "Status") {
            if status != STATUS {
                bad.push(format!("{id}: status is {status:?}, expected {STATUS:?}"));
            }
        }
        if let Some(evidence) = field(body, "Evidence") {
            if !cites_location(evidence) {
                bad.push(format!("{id}: evidence names no file with a line or section"));
            }
        }
    }
    assert!(bad.is_empty(), "incomplete matrix entries: {bad:?}");
    let ids: Vec<&str> = found.iter().map(|(id, _)| id.as_str()).collect();
    let mut dedup = ids.clone();
    dedup.sort_unstable();
    dedup.dedup();
    assert_eq!(dedup.len(), ids.len(), "a finding has two entries: {ids:?}");
}

/// Phrases that would state an approval. "Approved hybrid groups" names a
/// list the G-CRYPTO reviewer approves later and is not a claim.
const APPROVAL_CLAIMS: &[&str] =
    &["is approved", "are approved", "was approved", "approved by", "approved on", "marked approved", "status: approved"];
const NEGATED_APPROVALS: &[&str] = &["nothing is approved", "never approves", "not approved", "is not approved", "none is approved"];

fn claims_approval(line: &str) -> bool {
    let mut lower = line.to_lowercase();
    for phrase in NEGATED_APPROVALS {
        lower = lower.replace(phrase, "");
    }
    APPROVAL_CLAIMS.iter().any(|p| lower.contains(p))
}

#[test]
fn approval_claims_are_recognised() {
    assert!(claims_approval("TLS-01 is approved by the reviewer"));
    assert!(claims_approval("Status: approved"));
    assert!(!claims_approval("Status: nothing is approved."));
    assert!(!claims_approval("offers only approved hybrid groups"));
    assert!(!claims_approval("the profile (G-CRYPTO, proposal, not approved)"));
}

#[test]
fn matrix_marks_nothing_approved() {
    let matrix = read(MATRIX);
    for (n, line) in matrix.lines().enumerate() {
        assert!(!claims_approval(line), "{MATRIX}:{}: states an approval: {line}", n + 1);
    }
}

#[test]
fn tls_findings_all_have_entries() {
    let matrix = read(MATRIX);
    let ids: Vec<String> = entries(&matrix).into_iter().map(|(id, _)| id).collect();
    for id in TLS_FINDINGS {
        assert!(ids.iter().any(|i| i == id), "{id} has no entry in {MATRIX}");
    }
}

/// Every row of a table whose header has a `Verification` column states
/// `verified` (with a section or API item in the `Sections` column) or
/// `unverified`.
#[test]
fn standards_rows_say_whether_they_were_verified() {
    let matrix = read(MATRIX);
    let mut tables = 0;
    let mut lines = matrix.lines().peekable();
    while let Some(line) = lines.next() {
        if !(line.starts_with('|') && line.contains("| Verification |")) {
            continue;
        }
        tables += 1;
        let header: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
        let col = header.iter().position(|h| *h == "Verification").unwrap();
        let sections = header.iter().position(|h| *h == "Sections").expect("a standards table needs a Sections column");
        lines.next(); // the separator row
        let mut rows = 0;
        while let Some(row) = lines.next_if(|l| l.starts_with('|')) {
            rows += 1;
            let cells: Vec<&str> = row.trim_matches('|').split('|').map(str::trim).collect();
            let verification = cells.get(col).copied().unwrap_or("").to_lowercase();
            if verification.starts_with("verified") {
                let s = cells.get(sections).copied().unwrap_or("");
                // A standard names a numbered section; a library names an API
                // item in a code span.
                assert!(s.chars().any(|c| c.is_ascii_digit()) || s.contains('`'), "verified row names no section or API item: {row}");
            } else {
                assert!(verification.starts_with("unverified"), "row neither verified nor unverified: {row}");
            }
        }
        assert!(rows > 0, "empty standards table");
    }
    assert!(tables > 0, "{MATRIX} has no standards table with a Verification column");
}

#[test]
fn tls_design_answers_each_finding() {
    let arch = read(ARCH);
    let section = arch.split("\n## 11.").nth(1).expect("privacy-architecture.md has no section 11");
    let section = section.split("\n## 12.").next().unwrap();
    for id in TLS_FINDINGS {
        assert!(section.contains(id), "privacy-architecture.md section 11 does not answer {id}");
    }
    assert!(section.contains("state machine"), "section 11 has no TLS connection state machine");
    assert!(section.contains("0-RTT"), "section 11 does not settle 0-RTT");
    assert!(section.contains("RecordOnly"), "section 11 does not name the probe's record-only verifier");
    let tm = read(THREAT_MODEL);
    for id in TLS_FINDINGS {
        assert!(tm.lines().any(|l| l.starts_with("| P") && l.contains(id)), "no threat-model row cites {id}");
    }
}
