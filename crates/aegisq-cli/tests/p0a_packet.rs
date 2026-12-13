//! Shape of the P0a review packet (docs/PLAN_2.0.md, workstream
//! P0A-R-packet).
//!
//! * The matrix has an entry for every one of the 23 findings of the review
//!   input's findings register (section 5), with the five fields checked by
//!   `p0a_remediation.rs`, and a summary row per finding.
//! * `P0A_CRYPTO_SECURITY_REVIEW.md` names every finding with its severity,
//!   status, the design it changed and what remains open; nothing in it or in
//!   any other packet document states an approval.
//! * `P0A_ADVERSARIAL_TEST_PLAN.md` maps every row of the review input's
//!   section 6 to a planned test with an acceptance criterion, a negative
//!   control and the work item of PLAN_2.0.md that builds it, and every
//!   finding to at least one planned test.
//! * `P0A_TEST_VECTORS.md` specifies vector families for each finding area
//!   and computes no vector.
//! * `P0A_HANDOFF.md` lists each reviewed document with a SHA-256 that matches
//!   the committed file, the questions for each reviewer, and the ledger entry
//!   shape the owner records; it lists every P0a design and packet document.
//! * PLAN_2.0.md: every enforcement-track item cites the findings it depends
//!   on, every finding is cited by at least one of them, and the
//!   implementation order follows the review input's section 8.
//!
//! These read files only, so they give the same answer in every feature set.

use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

const REVIEW_INPUT: &str = "docs/review/p0a-owner-design-review-2026-12-13.md";
const MATRIX: &str = "docs/review/P0A_REMEDIATION_MATRIX.md";
const SUMMARY: &str = "docs/review/P0A_CRYPTO_SECURITY_REVIEW.md";
const TEST_PLAN: &str = "docs/review/P0A_ADVERSARIAL_TEST_PLAN.md";
const VECTORS: &str = "docs/review/P0A_TEST_VECTORS.md";
const HANDOFF: &str = "docs/review/P0A_HANDOFF.md";
const PLAN: &str = "docs/PLAN_2.0.md";

/// Documents the handoff must list with a hash: the P0a designs, the threat
/// model, the review input and every packet document except the handoff.
const HANDED_OFF: &[&str] = &[
    "docs/design/privacy-architecture.md",
    "docs/design/data-policy.md",
    "docs/design/pseudonymization-dlp.md",
    "docs/design/vault-and-ledger.md",
    "docs/design/aibom.md",
    "docs/design/privacy-threat-model.md",
    REVIEW_INPUT,
    MATRIX,
    SUMMARY,
    TEST_PLAN,
    VECTORS,
];

/// The enforcement-track work items of PLAN_2.0.md that have their own
/// section (`#### <id>: ...`).
const ENFORCEMENT_SECTIONS: &[&str] = &["W1-10", "W1-11", "W1-12", "W1-13", "W1-14", "W1-20", "W1-21"];

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn read(rel: &str) -> String {
    let path = repo().join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// The cells of a Markdown table row, trimmed; `None` for a line that is not
/// a row or is a separator row.
fn cells(line: &str) -> Option<Vec<&str>> {
    let line = line.trim();
    if !line.starts_with('|') || line.trim_matches(|c| c == '|' || c == '-' || c == ' ' || c == ':').is_empty() {
        return None;
    }
    Some(line.trim_matches('|').split('|').map(str::trim).collect())
}

/// The finding register of the review input: `(id, severity)` for each row of
/// the section 5 table.
fn register() -> Vec<(String, String)> {
    let review = read(REVIEW_INPUT);
    let start = review.find("## 5. Findings register").expect("the review input has no findings register");
    let end = review[start..].find("\n## 6.").map_or(review.len(), |e| start + e);
    review[start..end]
        .lines()
        .filter_map(cells)
        .filter(|c| c.len() >= 3 && c[0] != "ID")
        .map(|c| (c[0].to_string(), c[1].to_string()))
        .collect()
}

/// The rows of the review input's section 6 table: `(test, acceptance)`.
fn section6_rows() -> Vec<(String, String)> {
    let review = read(REVIEW_INPUT);
    let start = review.find("## 6. Required security testing").expect("the review input has no section 6");
    let end = review[start..].find("\n## 7.").map_or(review.len(), |e| start + e);
    review[start..end]
        .lines()
        .filter_map(cells)
        .filter(|c| c.len() >= 2 && c[0] != "Test")
        .map(|c| (c[0].to_string(), c[1].to_string()))
        .collect()
}

/// The numbered steps of the review input's section 8, text only.
fn section8_steps() -> Vec<String> {
    let review = read(REVIEW_INPUT);
    let start = review.find("## 8. Recommended implementation order").expect("the review input has no section 8");
    let end = review[start..].find("\n## Owner").map_or(review.len(), |e| start + e);
    review[start..end]
        .lines()
        .filter_map(|l| {
            let (num, rest) = l.split_once(". ")?;
            num.parse::<u32>().ok()?;
            Some(rest.trim().trim_end_matches('.').to_string())
        })
        .collect()
}

/// The table of `text` whose header row starts with `| <first> |`: the header
/// cells and the body rows.
fn table<'a>(text: &'a str, first: &str) -> (Vec<&'a str>, Vec<Vec<&'a str>>) {
    let prefix = format!("| {first} |");
    let mut lines = text.lines().skip_while(|l| !l.starts_with(&prefix));
    let header = cells(lines.next().unwrap_or_else(|| panic!("no table starting with {prefix:?}"))).unwrap();
    let body: Vec<Vec<&str>> = lines.skip(1).take_while(|l| l.starts_with('|')).filter_map(cells).collect();
    assert!(!body.is_empty(), "table {prefix:?} is empty");
    (header, body)
}

fn column(header: &[&str], name: &str) -> usize {
    header.iter().position(|h| *h == name).unwrap_or_else(|| panic!("no column {name:?} in {header:?}"))
}

/// Work-item ids such as `W1-10`, `W2-01` or `W1-19e` named in `text`.
fn work_items(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    for i in 0..chars.len().saturating_sub(4) {
        if chars[i] == 'W'
            && chars[i + 1].is_ascii_digit()
            && chars[i + 2] == '-'
            && chars[i + 3].is_ascii_digit()
            && chars[i + 4].is_ascii_digit()
        {
            if i > 0 && chars[i - 1].is_alphanumeric() {
                continue;
            }
            out.push(chars[i..i + 5].iter().collect());
        }
    }
    out
}

/// True if PLAN_2.0.md defines the work item `id` (a section heading or the
/// first cell of a W2/W3 table row).
fn plan_defines(plan: &str, id: &str) -> bool {
    plan.lines().any(|l| l.starts_with(&format!("#### {id}")) || l.starts_with(&format!("| {id} |")))
}

const APPROVAL_CLAIMS: &[&str] =
    &["is approved", "are approved", "was approved", "approved by", "approved on", "marked approved", "status: approved"];
const NEGATED_APPROVALS: &[&str] =
    &["nothing is approved", "never approves", "not approved", "is not approved", "none is approved", "is marked approved"];

fn claims_approval(line: &str) -> bool {
    let mut lower = line.to_lowercase();
    for phrase in NEGATED_APPROVALS {
        lower = lower.replace(phrase, "");
    }
    APPROVAL_CLAIMS.iter().any(|p| lower.contains(p))
}

#[test]
fn helpers_parse_tables_and_ids() {
    assert_eq!(cells("| a | b |"), Some(vec!["a", "b"]));
    assert_eq!(cells("|---|---|"), None);
    assert_eq!(cells("text"), None);
    assert_eq!(work_items("built by W1-14 and W2-01, not XW1-10"), ["W1-14", "W2-01"]);
    let (h, rows) = table("x\n| A | B |\n|---|---|\n| 1 | 2 |\n\nafter", "A");
    assert_eq!(h, ["A", "B"]);
    assert_eq!(rows, [vec!["1", "2"]]);
    assert!(claims_approval("VK-01 is approved"));
    assert!(!claims_approval("none is marked approved"));
    assert!(!claims_approval("only approved hybrid groups"));
}

#[test]
fn review_input_has_the_expected_shape() {
    let reg = register();
    assert_eq!(reg.len(), 23, "the findings register should list 23 findings: {reg:?}");
    assert_eq!(section6_rows().len(), 16, "section 6 should list 16 tests");
    assert_eq!(section8_steps().len(), 7, "section 8 should list 7 steps");
}

#[test]
fn matrix_has_every_finding_and_a_summary_row_for_each() {
    let matrix = read(MATRIX);
    for (id, severity) in register() {
        assert!(matrix.lines().any(|l| l.starts_with(&format!("### {id}:"))), "{id} has no entry in {MATRIX}");
        let row =
            matrix.lines().find(|l| l.starts_with(&format!("| [{id}]"))).unwrap_or_else(|| panic!("{MATRIX} has no summary row for {id}"));
        assert!(row.contains(&severity), "the summary row of {id} does not give its severity {severity}: {row}");
        assert!(row.contains("proposed, awaiting human review"), "the summary row of {id} does not give its status: {row}");
    }
}

#[test]
fn consolidated_review_covers_every_finding() {
    let summary = read(SUMMARY);
    let (header, rows) = table(&summary, "ID");
    let (sev, status, changed, open) =
        (column(&header, "Severity"), column(&header, "Status"), column(&header, "Design changed"), column(&header, "Remains open"));
    for (id, severity) in register() {
        let row = rows.iter().find(|r| r[0] == id).unwrap_or_else(|| panic!("{SUMMARY} has no row for {id}"));
        assert_eq!(row[sev], severity, "{id}: severity differs from the review input");
        assert_eq!(row[status], "proposed, awaiting human review", "{id}: unexpected status");
        assert!(row[changed].contains(".md"), "{id}: the design-changed cell names no document");
        assert!(!row[open].is_empty(), "{id}: nothing listed as remaining open");
    }
    assert_eq!(rows.len(), 23, "{SUMMARY} lists findings that are not in the register");
}

#[test]
fn packet_documents_mark_nothing_approved() {
    for doc in [SUMMARY, TEST_PLAN, VECTORS, HANDOFF, MATRIX] {
        for (n, line) in read(doc).lines().enumerate() {
            assert!(!claims_approval(line), "{doc}:{}: states an approval: {line}", n + 1);
        }
    }
}

#[test]
fn every_section6_row_maps_to_a_planned_test() {
    let plan_doc = read(TEST_PLAN);
    let plan = read(PLAN);
    let (header, rows) = table(&plan_doc, "Review test");
    let (id, criterion, control, item) = (
        column(&header, "Test"),
        column(&header, "Acceptance criterion"),
        column(&header, "Negative control"),
        column(&header, "Work item"),
    );
    for (test, _) in section6_rows() {
        let row = rows.iter().find(|r| r[0] == test).unwrap_or_else(|| panic!("{TEST_PLAN} does not map the section 6 row {test:?}"));
        assert!(row[id].starts_with("AT-"), "{test}: no planned test id");
        assert!(row[criterion].len() > 20, "{test}: no acceptance criterion");
        assert!(row[control].len() > 10, "{test}: no negative control");
        let items = work_items(row[item]);
        assert!(!items.is_empty(), "{test}: names no work item");
        for w in items {
            assert!(plan_defines(&plan, &w), "{test}: work item {w} is not defined in {PLAN}");
        }
    }
    assert_eq!(rows.len(), section6_rows().len(), "{TEST_PLAN} maps rows that are not in section 6");
}

#[test]
fn every_finding_has_a_planned_test() {
    let plan_doc = read(TEST_PLAN);
    for (id, _) in register() {
        assert!(plan_doc.lines().any(|l| l.starts_with("| ") && l.contains(&id)), "no planned test in {TEST_PLAN} cites {id}");
    }
    assert!(
        plan_doc.contains("Production cryptographic keys are never distributed to general-purpose test or compute worker pools"),
        "{TEST_PLAN} does not carry the review input's rule on production keys"
    );
}

#[test]
fn test_vector_spec_covers_each_area_and_computes_nothing() {
    let vectors = read(VECTORS);
    for area in ["TLS", "PS", "LD", "VK"] {
        assert!(vectors.lines().any(|l| l.starts_with("## ") && l.contains(area)), "{VECTORS} has no section for {area}");
    }
    for needle in ["RFC 8785", "negative control", "0x11EC", "manifest"] {
        assert!(vectors.contains(needle), "{VECTORS} does not mention {needle:?}");
    }
    // Specifications only: no 64-hex-digit digest or key appears.
    for (n, line) in vectors.lines().enumerate() {
        let run =
            line.chars().fold((0usize, 0usize), |(cur, max), c| if c.is_ascii_hexdigit() { (cur + 1, max.max(cur + 1)) } else { (0, max) });
        assert!(run.1 < 32, "{VECTORS}:{}: holds a long hexadecimal value; vectors are not computed here", n + 1);
    }
}

#[test]
fn handoff_hashes_match_the_committed_documents() {
    let handoff = read(HANDOFF);
    let (header, rows) = table(&handoff, "Document");
    let (doc, hash) = (column(&header, "Document"), column(&header, "SHA-256"));
    let mut listed = Vec::new();
    for row in &rows {
        let path = row[doc].trim_matches('`');
        let expected = row[hash].trim_matches('`');
        assert_eq!(expected.len(), 64, "{path}: not a SHA-256 value: {expected}");
        let bytes = std::fs::read(repo().join(path)).unwrap_or_else(|e| panic!("{path}: {e}"));
        assert_eq!(sha256_hex(&bytes), expected, "{HANDOFF}: the hash of {path} does not match the committed file");
        listed.push(path.to_string());
    }
    for path in HANDED_OFF {
        assert!(listed.iter().any(|l| l == path), "{HANDOFF} does not list {path}");
    }
    assert!(!listed.iter().any(|l| l == HANDOFF), "{HANDOFF} cannot list its own hash");
}

#[test]
fn handoff_has_reviewer_questions_and_the_ledger_entry_shape() {
    let handoff = read(HANDOFF);
    assert!(handoff.contains("security reviewer") && handoff.contains("cryptographer"), "{HANDOFF} does not address both reviewers");
    for path in HANDED_OFF.iter().take(6) {
        let name = path.rsplit('/').next().unwrap();
        assert!(handoff.contains(&format!("### Questions on {name}")), "{HANDOFF} has no questions on {name}");
    }
    for key in ["[[review]]", "path = ", "sha256 = ", "gate = ", "reviewer = ", "date = ", "scope = ", "verified_by = "] {
        assert!(handoff.contains(key), "{HANDOFF} does not show the ledger key {key:?}");
    }
    assert!(handoff.contains("Only the owner"), "{HANDOFF} does not say that only the owner records entries");
}

/// The position of the PLAN section heading `#### <id>-<name>: ...`.
fn plan_heading(plan: &str, id: &str) -> usize {
    plan.find(&format!("\n#### {id}-")).unwrap_or_else(|| panic!("{PLAN} has no section {id}")) + 1
}

/// The text of the PLAN section `#### <id>-<name>: ...` up to the next
/// heading.
fn plan_section<'a>(plan: &'a str, id: &str) -> &'a str {
    let start = plan_heading(plan, id);
    let rest = &plan[start..];
    let end = rest[1..].find("\n#").map_or(rest.len(), |e| e + 1);
    &rest[..end]
}

#[test]
fn enforcement_items_cite_their_findings() {
    let plan = read(PLAN);
    let ids: Vec<String> = register().into_iter().map(|(id, _)| id).collect();
    let mut cited = std::collections::BTreeSet::new();
    for item in ENFORCEMENT_SECTIONS {
        let text = plan_section(&plan, item);
        let line = text.lines().find(|l| l.starts_with("Findings:")).unwrap_or_else(|| panic!("{item} has no Findings line"));
        let here: Vec<&String> = ids.iter().filter(|id| line.contains(id.as_str())).collect();
        assert!(!here.is_empty(), "{item} cites no finding: {line}");
        cited.extend(here.into_iter().cloned());
    }
    // W2 and W3 rows carry a Findings column.
    let w2 = &plan[plan.find("## W2:").unwrap()..plan.find("## W3:").unwrap()];
    let w3 = &plan[plan.find("## W3:").unwrap()..plan.find("## Integration").unwrap()];
    for part in [w2, w3] {
        let (header, rows) = table(part, "Id");
        let col = column(&header, "Findings");
        for row in rows {
            cited.extend(ids.iter().filter(|id| row[col].contains(id.as_str())).cloned());
        }
    }
    for id in &ids {
        assert!(cited.contains(id), "no enforcement-track item cites {id}");
    }
}

#[test]
fn implementation_order_follows_review_section_8() {
    let plan = read(PLAN);
    let start = plan.find("\n#### Implementation order").expect("PLAN has no implementation order section") + 1;
    let block = &plan[start..];
    let block = &block[..block[1..].find("\n#").map_or(block.len(), |e| e + 1)];
    let (header, rows) = table(block, "Step");
    let (review_col, items_col) = (column(&header, "Review section 8"), column(&header, "Work items"));
    let steps = section8_steps();
    assert_eq!(rows.len(), steps.len(), "the implementation order does not have the seven review steps");
    for (n, (row, step)) in rows.iter().zip(&steps).enumerate() {
        assert_eq!(row[0], (n + 1).to_string(), "step numbers out of order");
        assert_eq!(row[review_col], step, "step {} does not follow review section 8", n + 1);
        for w in work_items(row[items_col]) {
            assert!(plan_defines(&plan, &w), "step {}: work item {w} is not defined", n + 1);
        }
        assert!(!work_items(row[items_col]).is_empty(), "step {} names no work item", n + 1);
    }
    // The enforcement sections appear in the order of the steps: hybrid TLS
    // right after the gateway core, the ledger before pseudonymization.
    let pos = |id: &str| plan_heading(&plan, id);
    assert!(pos("W1-10") < pos("W1-14") && pos("W1-14") < pos("W1-12"), "hybrid TLS does not follow the gateway core");
    assert!(pos("W1-21") < pos("W1-20"), "the ledger does not come before reversible pseudonymization");
}
