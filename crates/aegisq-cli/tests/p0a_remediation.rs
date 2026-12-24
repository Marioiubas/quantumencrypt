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
//! * The pseudonymization findings PS-01 to PS-05 all have entries
//!   (P0A-R-pseudonymization); pseudonymization-dlp.md answers each of them,
//!   has a mapping lifecycle and a response release state machine, the
//!   seven-step response pipeline and 128-bit identifiers, and no longer says
//!   surrogates of two sessions "never match"; data-policy.md states the
//!   PS-01 invariant where classification and transforms meet; the threat
//!   model has rows that cite each finding.
//! * The signed-ledger findings LD-01 to LD-07 all have entries
//!   (P0A-R-ledger); vault-and-ledger.md part 2 answers each of them, with
//!   the intent and outcome state machine and the checkpoint acceptance state
//!   machine, RFC 8785 in place of sorted-key JSON, golden-vector
//!   specification, the verifier result classes, the corrected ratchet
//!   text, the offline and online verification split, `content_tag` disabled
//!   in the first profile and signature agility fields; privacy-architecture.md
//!   4.1 records the intent before transmission; the threat model has rows
//!   that cite each finding.
//! * The vault findings VK-01 to VK-07 all have entries (P0A-R-vault), with
//!   NIST SP 800-38D and RFC 5083, RFC 9629, RFC 9936 and RFC 9180 verified in
//!   the VK standards table; vault-and-ledger.md part 1 answers each of them:
//!   a data key per immutable object or credential version with the SP
//!   800-38D limits recorded and the open nonce choice removed (VK-01),
//!   authoritative version state outside the KMS encryption context and no
//!   sensitive data in that context (VK-02), an erasure hierarchy with the
//!   five lifecycle states and an erasure lifecycle state machine (VK-03), an
//!   authenticated manifest and recipient policy (VK-04), E4 as the default,
//!   E1 experimental, E2 deferred and E3 after review (VK-05), cache
//!   partitioning, invalidation and in-flight semantics with a credential
//!   cache state machine (VK-06), and independently authenticated workload
//!   authorization with the RFC 9180 limits, design-only until P2 (VK-07);
//!   the threat model has rows that cite each finding; and PLAN_2.0.md lists
//!   the owner-decision recommendations of review section 7 as proposed
//!   defaults, not as decided.
//!
//! These read files only, so they give the same answer in every feature set.

use std::path::{Path, PathBuf};

const MATRIX: &str = "docs/review/P0A_REMEDIATION_MATRIX.md";
const REVIEW: &str = "docs/review/p0a-owner-design-review-2026-12-13.md";
const ARCH: &str = "docs/design/privacy-architecture.md";
const THREAT_MODEL: &str = "docs/design/privacy-threat-model.md";
const DLP: &str = "docs/design/pseudonymization-dlp.md";
const POLICY: &str = "docs/design/data-policy.md";

const FIELDS: &[&str] = &["Evidence", "Proposed correction", "Acceptance test", "Remaining assumptions", "Status"];
const STATUS: &str = "proposed, awaiting human review";
const TLS_FINDINGS: &[&str] = &["TLS-01", "TLS-02", "TLS-03", "TLS-04"];
const PS_FINDINGS: &[&str] = &["PS-01", "PS-02", "PS-03", "PS-04", "PS-05"];
const LD_FINDINGS: &[&str] = &["LD-01", "LD-02", "LD-03", "LD-04", "LD-05", "LD-06", "LD-07"];
const LEDGER: &str = "docs/design/vault-and-ledger.md";
const VK_FINDINGS: &[&str] = &["VK-01", "VK-02", "VK-03", "VK-04", "VK-05", "VK-06", "VK-07"];
const PLAN: &str = "docs/PLAN_2.0.md";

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

#[test]
fn ps_findings_all_have_entries() {
    let matrix = read(MATRIX);
    let ids: Vec<String> = entries(&matrix).into_iter().map(|(id, _)| id).collect();
    for id in PS_FINDINGS {
        assert!(ids.iter().any(|i| i == id), "{id} has no entry in {MATRIX}");
    }
}

/// The text of the section that starts at the heading line `start` (exact
/// prefix, e.g. `### 3.5 `) and ends at the next heading of the same or a
/// higher level.
fn section<'a>(text: &'a str, start: &str) -> &'a str {
    let level = start.chars().take_while(|c| *c == '#').count();
    let begin = text.find(&format!("\n{start}")).unwrap_or_else(|| panic!("no section {start:?}")) + 1;
    let rest = &text[begin..];
    let mut end = rest.len();
    let mut offset = 0;
    for (n, line) in rest.split_inclusive('\n').enumerate() {
        if n > 0 {
            let hashes = line.chars().take_while(|c| *c == '#').count();
            if hashes > 0 && hashes <= level && line[hashes..].starts_with(' ') {
                end = offset;
                break;
            }
        }
        offset += line.len();
    }
    &rest[..end]
}

#[test]
fn section_helper_stops_at_the_next_heading() {
    let text = "# T\n## 3. A\n### 3.1 B\nb\n#### 3.1.1 C\nc\n### 3.2 D\nd\n## 4. E\n";
    assert_eq!(section(text, "### 3.1 "), "### 3.1 B\nb\n#### 3.1.1 C\nc\n");
    assert_eq!(section(text, "## 3. "), "## 3. A\n### 3.1 B\nb\n#### 3.1.1 C\nc\n### 3.2 D\nd\n");
}

#[test]
fn pseudonymization_design_answers_each_finding() {
    let dlp = read(DLP);
    for id in PS_FINDINGS {
        assert!(dlp.contains(id), "{DLP} does not answer {id}");
    }
    // PS-02 and PS-04: the two state machines the plan asks for.
    let lower = dlp.to_lowercase();
    assert!(lower.contains("mapping lifecycle state machine"), "{DLP} has no mapping lifecycle state machine");
    assert!(lower.contains("response release state machine"), "{DLP} has no response release state machine");
    // PS-03: the typed seven-step pipeline with a reparse before release.
    let pipeline = section(&dlp, "### 3.5 ");
    assert!(pipeline.contains("PS-03"), "section 3.5 does not answer PS-03");
    for step in 1..=7 {
        assert!(pipeline.contains(&format!("\n{step}. ")), "section 3.5 has no step {step}");
    }
    assert!(!pipeline.contains("\n8. "), "section 3.5 has more than seven steps");
    assert!(pipeline.to_lowercase().contains("reparse"), "section 3.5 does not reparse after restoring");
    // PS-05: 128-bit identifiers, the collision bound, and no absolute claim.
    assert!(dlp.contains("128 random bits"), "{DLP} does not specify 128-bit surrogate identifiers");
    assert!(dlp.contains("n(n-1)/2^(b+1)"), "{DLP} does not state the collision bound");
    assert!(!lower.contains("never match each other"), "{DLP} still says surrogates of two sessions never match");
    assert!(!dlp.contains("at least 64 random bits"), "{DLP} still names the 64-bit minimum");
    // PS-01: an invariant, not a recommendation.
    assert!(!dlp.contains("SHOULD NOT declassify"), "{DLP} still states PS-01 as a recommendation");
}

#[test]
fn data_policy_states_the_declassification_invariant() {
    let policy = read(POLICY);
    let flows = section(&policy, "### 5.3 ");
    assert!(flows.contains("PS-01"), "{POLICY} section 5.3 does not state the PS-01 invariant");
    assert!(
        !flows.contains("this design recommends that `restricted` is never declassified"),
        "{POLICY} 5.3 still recommends rather than requires"
    );
    let classes = section(&policy, "### 4.3 ");
    assert!(classes.contains("never lowers"), "{POLICY} section 4.3 does not say a detector pass never lowers a class");
}

#[test]
fn threat_model_cites_each_ps_finding() {
    let tm = read(THREAT_MODEL);
    for id in PS_FINDINGS {
        assert!(tm.lines().any(|l| l.starts_with("| P") && l.contains(id)), "no threat-model row cites {id}");
    }
}

#[test]
fn ld_findings_all_have_entries() {
    let matrix = read(MATRIX);
    let ids: Vec<String> = entries(&matrix).into_iter().map(|(id, _)| id).collect();
    for id in LD_FINDINGS {
        assert!(ids.iter().any(|i| i == id), "{id} has no entry in {MATRIX}");
    }
    // The plan asks for the RFC 8785 sections to be verified.
    let ld = section(&matrix, "## LD");
    let jcs = ld.lines().find(|l| l.starts_with("| RFC 8785")).expect("the LD standards table has no RFC 8785 row");
    assert!(jcs.contains("| verified"), "the RFC 8785 row is not verified: {jcs}");
}

/// Part 2 of vault-and-ledger.md: the audit ledger, up to the owner
/// decisions.
fn ledger_part(text: &str) -> &str {
    let start = text.find("\n## Part 2: Audit ledger").expect("no part 2");
    let rest = &text[start..];
    let end = rest.find("\n## Decisions for the owner").expect("no decisions section after part 2");
    &rest[..end]
}

#[test]
fn ledger_design_answers_each_finding() {
    let text = read(LEDGER);
    let part = ledger_part(&text);
    let lower = part.to_lowercase();
    for id in LD_FINDINGS {
        assert!(part.contains(id), "{LEDGER} part 2 does not answer {id}");
    }
    // LD-01: the independent signer is mandatory for the strong profile.
    assert!(lower.contains("strong assurance profile"), "part 2 defines no strong assurance profile");
    // LD-02 and LD-01: the two state machines the plan asks for.
    assert!(lower.contains("intent and outcome state machine"), "part 2 has no intent and outcome state machine");
    assert!(lower.contains("checkpoint acceptance state machine"), "part 2 has no checkpoint acceptance state machine");
    // LD-03: the verifier result classes, and no first-checkpoint trust root.
    for class in ["chain valid", "signature valid", "anchor verified", "freshness verified", "completeness unknown", "verification failed"]
    {
        assert!(lower.contains(class), "part 2 does not name the verifier result class {class:?}");
    }
    assert!(!lower.contains("which acts as a new trust root"), "part 2 still makes the first retained checkpoint a trust root");
    // LD-04: RFC 8785 with exact integer rules and golden vectors.
    assert!(part.contains("RFC 8785"), "part 2 does not adopt RFC 8785");
    assert!(!lower.contains("deterministic json with sorted keys"), "part 2 still offers sorted-key JSON as the canonical form");
    assert!(lower.contains("golden vector"), "part 2 has no golden-vector specification");
    assert!(lower.contains("2^53"), "part 2 does not state the integer range rule");
    // LD-05: the ratchet direction corrected, independent keys preferred.
    assert!(
        !lower.contains("an old epoch cannot be shredded while a newer one is kept"),
        "part 2 still states the ratchet direction backwards"
    );
    assert!(lower.contains("independent random epoch keys"), "part 2 does not prefer independent random epoch keys");
    // LD-06: offline and online verification, and `content_tag` off.
    assert!(lower.contains("tag verification: not performed"), "part 2 does not report tag verification as not performed offline");
    assert!(lower.contains("authorized online"), "part 2 has no authorized online verification mode");
    assert!(lower.contains("`content_tag` is disabled in the first profile"), "part 2 does not disable `content_tag` in the first profile");
    // LD-07: signature agility.
    for field in ["`sig_alg`", "`signing_key_version`"] {
        assert!(part.contains(field), "part 2 has no checkpoint field {field}");
    }
}

#[test]
fn architecture_records_intent_before_transmission() {
    let arch = read(ARCH);
    let lifecycle = section(&arch, "### 4.1 ");
    assert!(lifecycle.contains("LD-02"), "privacy-architecture.md 4.1 does not answer LD-02");
    let wire = lifecycle.find("═══").expect("no transmission line in the 4.1 diagram");
    let intent = lifecycle.find("audit intent").expect("4.1 does not record the audit intent");
    let outcome = lifecycle.find("audit outcome").expect("4.1 does not record the audit outcome");
    assert!(intent < wire, "4.1 records the intent after transmission");
    assert!(outcome > wire, "4.1 records the outcome before transmission");
    assert!(!lifecycle.contains("9 audit: one ledger record"), "4.1 still audits only after the response");
}

#[test]
fn threat_model_cites_each_ld_finding() {
    let tm = read(THREAT_MODEL);
    for id in LD_FINDINGS {
        assert!(tm.lines().any(|l| l.starts_with("| P") && l.contains(id)), "no threat-model row cites {id}");
    }
}

#[test]
fn vk_findings_all_have_entries() {
    let matrix = read(MATRIX);
    let ids: Vec<String> = entries(&matrix).into_iter().map(|(id, _)| id).collect();
    for id in VK_FINDINGS {
        assert!(ids.iter().any(|i| i == id), "{id} has no entry in {MATRIX}");
    }
    // The plan asks for these sources to be verified.
    let vk = section(&matrix, "## VK");
    for source in ["| NIST SP 800-38D", "| RFC 5083", "| RFC 9629", "| RFC 9936", "| RFC 9180"] {
        let row = vk.lines().find(|l| l.starts_with(source)).unwrap_or_else(|| panic!("the VK standards table has no {source} row"));
        assert!(row.contains("| verified"), "the {source} row is not verified: {row}");
    }
}

/// Part 1 of vault-and-ledger.md: the vault, up to part 2.
fn vault_part(text: &str) -> &str {
    let start = text.find("\n## Part 1: Vault").expect("no part 1");
    let rest = &text[start..];
    let end = rest.find("\n## Part 2: Audit ledger").expect("no part 2 after part 1");
    &rest[..end]
}

/// The first table row of `text` whose first cell is `id`.
fn table_row<'a>(text: &'a str, id: &str) -> &'a str {
    let start = format!("| {id} |");
    text.lines().find(|l| l.starts_with(&start)).unwrap_or_else(|| panic!("no table row {id}"))
}

#[test]
fn vault_design_answers_each_finding() {
    let text = read(LEDGER);
    let part = vault_part(&text);
    let lower = part.to_lowercase();
    for id in VK_FINDINGS {
        assert!(part.contains(id), "{LEDGER} part 1 does not answer {id}");
    }
    // VK-01: a data key per immutable object or credential version, the SP
    // 800-38D limits recorded, and the open nonce choice gone.
    assert!(lower.contains("per credential version"), "part 1 does not use a data key per credential version");
    assert!(part.contains("SP 800-38D"), "part 1 does not record the NIST SP 800-38D limits");
    assert!(part.contains("2^32"), "part 1 does not state the 2^32 invocation limit");
    assert!(
        !part.contains("random 96-bit nonces with a bounded number of encryptions per DEK, or a counter"),
        "part 1 still leaves the nonce choice open"
    );
    assert!(
        !part.contains("under a per-tenant data encryption key (DEK)"),
        "part 1 still encrypts secrets under a long-lived per-tenant DEK"
    );
    // VK-02: authoritative version state outside the encryption context, and
    // nothing sensitive in the context.
    assert!(
        !part.contains("(in the KMS encryption context or the secret manager)"),
        "V8 still treats the encryption context as a version store"
    );
    assert!(part.contains("CloudTrail"), "part 1 does not say the encryption context appears in plaintext in logs");
    assert!(lower.contains("rollback-resistant"), "part 1 names no rollback-resistant version record");
    // VK-03: the erasure hierarchy and the five lifecycle states.
    for state in ["active", "disabled (reversible)", "pending deletion", "destruction confirmed by kms", "erasure incomplete"] {
        assert!(lower.contains(state), "part 1 does not name the erasure state {state:?}");
    }
    assert!(lower.contains("erasure lifecycle state machine"), "part 1 has no erasure lifecycle state machine");
    assert!(lower.contains("erasure hierarchy"), "part 1 has no erasure hierarchy table");
    // VK-04: an authenticated manifest and recipient policy.
    assert!(lower.contains("authenticated manifest"), "part 1 has no authenticated manifest");
    assert!(lower.contains("recipient policy"), "part 1 has no recipient policy");
    assert!(part.contains("RFC 5083"), "part 1 does not cite RFC 5083");
    // VK-05: E4 default, E1 experimental, E2 deferred, E3 after review.
    assert!(table_row(part, "E4").contains("Default"), "E4 is not the default profile");
    assert!(table_row(part, "E1").contains("Experimental"), "E1 is not marked experimental");
    assert!(table_row(part, "E2").contains("Deferred"), "E2 is not deferred");
    assert!(table_row(part, "E3").contains("After interoperability and independent review"), "E3 is not held until review");
    assert!(!part.contains("E1 until then"), "part 1 still recommends E1 until a composite exists");
    // VK-06: cache identity, invalidation and in-flight semantics.
    assert!(lower.contains("principal scope"), "the cache identity does not include the principal scope");
    assert!(lower.contains("in-flight"), "part 1 does not define in-flight behaviour");
    assert!(lower.contains("credential cache state machine"), "part 1 has no credential cache state machine");
    assert!(lower.contains("does not promise immediate global revocation"), "part 1 does not disclaim immediate global revocation");
    // VK-07: independently authenticated workload authorization and HPKE
    // limits, design-only until P2.
    assert!(lower.contains("independently authenticated"), "part 1 has no independently authenticated workload binding");
    assert!(part.contains("RFC 9180"), "part 1 does not cite RFC 9180");
    assert!(lower.contains("design-only until p2"), "part 1 does not keep key release design-only until P2");
}

#[test]
fn threat_model_cites_each_vk_finding() {
    let tm = read(THREAT_MODEL);
    for id in VK_FINDINGS {
        assert!(tm.lines().any(|l| l.starts_with("| P") && l.contains(id)), "no threat-model row cites {id}");
    }
}

/// Review section 7 recommendations, by the name of their decision.
const REVIEW_DECISIONS: &[&str] = &[
    "Credential custody",
    "First KMS",
    "KMS outage",
    "Credential cache",
    "Envelope encryption",
    "Erasure granularity",
    "Ledger class visibility",
    "Prompt content tags",
    "Observe-mode audit failure",
    "Checkpoint signatures",
    "External anchoring",
    "Confidential computing",
    "HSM integration",
    "Tag verification",
    "Checkpoint signer",
];

#[test]
fn plan_lists_review_recommendations_as_proposed_defaults() {
    let plan = read(PLAN);
    let decisions = section(&plan, "## Decisions for the owner");
    let start =
        decisions.find("Proposed by the P0a design review input").expect("PLAN decisions do not list the review section 7 recommendations");
    // The heading line and its list, up to the next blank line.
    let block = &decisions[start..];
    let block = &block[..block.find("\n\n").unwrap_or(block.len())];
    assert!(block.contains("not decided"), "the recommendations are not marked as not decided");
    assert!(!block.contains("Answered"), "the recommendations are listed as answered");
    for name in REVIEW_DECISIONS {
        assert!(block.contains(&format!("**{name}:**")), "PLAN decisions do not list the recommendation {name:?}");
    }
}

#[test]
fn no_transform_declassifies_restricted_until_the_owner_decides() {
    // F43 of the AI review of 2026-12-23: the two designs disagreed about
    // `redact`. Both must state the same rule, and the choice stays the
    // owner's decision 6 of data-policy.md.
    let policy = read(POLICY);
    let rule = section(&policy, "### 5.3 ");
    for word in ["`redact`", "`drop-field`", "decision 6"] {
        assert!(rule.contains(word), "data-policy.md 5.3 does not name {word}");
    }
    let dlp = read(DLP);
    let classes = section(&dlp, "### 2.3 ");
    for word in ["`redact`", "`drop-field`", "decision 6"] {
        assert!(classes.contains(word), "pseudonymization-dlp.md 2.3 does not name {word}");
    }
    for text in [&policy, &dlp] {
        let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(flat.contains("No transform") || flat.contains("no transform"), "a design no longer states the rule");
    }
}

#[test]
fn every_planned_test_the_matrix_names_is_in_the_test_plan() {
    let plan = read("docs/review/P0A_ADVERSARIAL_TEST_PLAN.md");
    let matrix = read(MATRIX);
    let mut seen = 0;
    for (i, _) in matrix.match_indices("AT-") {
        let digits: String = matrix[i + 3..].chars().take_while(char::is_ascii_digit).collect();
        if digits.is_empty() {
            continue;
        }
        seen += 1;
        let id = format!("AT-{digits}");
        let row = plan.lines().any(|l| l.starts_with("| ") && l.split('|').take(4).any(|c| c.trim() == id) && l.split('|').count() >= 7);
        assert!(row, "the matrix names {id}, which has no row in the test plan");
    }
    assert!(seen >= 23, "found only {seen} planned tests in the matrix");
}
