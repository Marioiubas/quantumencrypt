//! Wording guard (workstream 09-04, CONTRIBUTING.md "Wording"): AegisQ's
//! README, user documents, review packet and report output never claim that
//! something is "quantum-safe", "compliant", "FIPS validated", "certified",
//! "audited" or "production-ready".
//!
//! A term is allowed only where it is not a claim:
//! * negated in its sentence before the term ("not", "never", "no", "without"
//!   and the like, or a `non-` prefix);
//! * mentioned as a word, in quotation marks or a code span;
//! * inside a phrase of [`DISCLAIMERS`], each of which advises rather than
//!   claims.
//!
//! The documents are read from the repository; the report text is what the
//! binary writes for the simulated bank (every `scan` format, `diff`,
//! `policy check`, `classify`, `mosca` and, with the `bench` feature,
//! `bench sizes`). Nothing here touches the network.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Lower-case terms that are claims unless negated, quoted or disclaimed.
const TERMS: &[&str] = &[
    "quantum-safe",
    "compliant",
    "fips validated",
    "fips-validated",
    "fips 140-2 validated",
    "fips 140-3 validated",
    "certified",
    "audited",
    "production-ready",
    "production ready",
];

/// Words that negate a term later in the same sentence.
const NEGATIONS: &[&str] =
    &["not", "never", "no", "nor", "neither", "without", "cannot", "isn't", "aren't", "doesn't", "don't", "won't", "nothing", "none"];

/// Phrases (lower case) that use a term to advise, not to claim. Each is
/// matched in full; add one only with a reason.
const DISCLAIMERS: &[&str] = &[
    // aegisq-policy risk.rs: the recommendation for experimental PQC libraries.
    "for production prefer a fips 140-3 validated provider",
];

#[derive(Debug, PartialEq)]
struct Claim {
    line: usize,
    term: &'static str,
    sentence: String,
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric()
}

/// The sentences of a line: split at `|` (table cells) and at `.`, `!`,
/// `?` or `;` followed by a space or the end.
fn sentences(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let bytes = line.as_bytes();
    for (i, c) in line.char_indices() {
        let end_of_sentence = matches!(c, '.' | '!' | '?' | ';') && bytes.get(i + 1).is_none_or(|b| *b == b' ');
        if c == '|' || end_of_sentence {
            out.push(&line[start..i]);
            start = i + c.len_utf8();
        }
    }
    out.push(&line[start..]);
    out
}

fn negated(before: &str) -> bool {
    if before.ends_with("non-") || before.ends_with("non ") {
        return true;
    }
    before.split(|c: char| !(c.is_alphanumeric() || c == '\'')).any(|w| NEGATIONS.contains(&w.trim_matches('\'')) || NEGATIONS.contains(&w))
}

fn quoted(before: &str, after: &str) -> bool {
    let open = before.chars().last();
    let close = after.chars().next();
    matches!(
        (open, close),
        (Some('"'), Some('"'))
            | (Some('`'), Some('`'))
            | (Some('\''), Some('\''))
            | (Some('\u{201c}'), Some('\u{201d}'))
            | (Some('\u{2018}'), Some('\u{2019}'))
    )
}

/// Every claim in `text`.
fn claims(text: &str) -> Vec<Claim> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let lower = line.to_lowercase();
        for sentence in sentences(&lower) {
            if DISCLAIMERS.iter().any(|d| sentence.contains(d)) {
                continue;
            }
            for term in TERMS {
                let mut from = 0;
                while let Some(i) = sentence[from..].find(term) {
                    let at = from + i;
                    let end = at + term.len();
                    from = end;
                    let before = &sentence[..at];
                    let after = &sentence[end..];
                    let bounded = !before.chars().last().is_some_and(is_word_char) && !after.chars().next().is_some_and(is_word_char);
                    if bounded && !negated(before) && !quoted(before, after) {
                        out.push(Claim { line: n + 1, term, sentence: sentence.trim().to_string() });
                    }
                }
            }
        }
    }
    out
}

fn assert_no_claims(what: &str, text: &str) {
    let found = claims(text);
    assert!(
        found.is_empty(),
        "{what} makes claims AegisQ never makes (CONTRIBUTING.md, Wording); negate, quote or reword them:\n{}",
        found.iter().map(|c| format!("  line {}: {:?} in {:?}", c.line, c.term, c.sentence)).collect::<Vec<_>>().join("\n")
    );
}

#[test]
fn claims_are_found() {
    for text in [
        "AegisQ makes your bank quantum-safe.",
        "The report is compliant with the regulation.",
        "Uses a FIPS validated module.",
        "Built on FIPS 140-3 validated code",
        "| AWS-LC | certified |",
        "Audited by an external firm.",
        "Production-ready since 1.0.",
        "It is not slow. It is quantum-safe.",
    ] {
        assert_eq!(claims(text).len(), 1, "{text:?} should be one claim: {:?}", claims(text));
    }
}

#[test]
fn negations_mentions_and_disclaimers_are_not_claims() {
    for text in [
        "A clean report does not mean the system is quantum-safe.",
        "Reports never say \"compliant\" or \"certified\".",
        "It is not an audit, not FIPS 140-3 validation and not legal advice.",
        "RustCrypto ml-kem (pure Rust, unaudited)",
        "a non-compliant estate",
        "Nothing is described as production-ready or audited.",
        "liboqs bindings (Open Quantum Safe)",
        "the words `quantum-safe` and 'certified'",
        "Use for experimentation only; for production prefer a FIPS 140-3 validated provider (e.g. AWS-LC)",
        "no component is audited",
        "a certificate, certificates and certification paths",
    ] {
        assert!(claims(text).is_empty(), "{text:?} is not a claim: {:?}", claims(text));
    }
}

#[test]
fn a_disclaimer_covers_only_its_own_sentence() {
    let text = "For production prefer a FIPS 140-3 validated provider. AegisQ is certified.";
    let found = claims(text);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].term, "certified");
}

// ---------------------------------------------------------------------------
// The repository's documents

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn read(rel: &str) -> String {
    let path = repo().join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

#[test]
fn readme_and_user_documents_make_no_claims() {
    let mut docs = vec!["README.md".to_string(), "SECURITY.md".to_string(), "CONTRIBUTING.md".to_string()];
    // Every document under docs/ except the plan (a work plan, whose "Never"
    // list names the words) and research notes that quote other documents.
    for dir in ["docs", "docs/review", "docs/design"] {
        let Ok(entries) = std::fs::read_dir(repo().join(dir)) else { continue };
        for entry in entries {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if path.extension().is_some_and(|e| e == "md") && name != "PLAN_1.0.md" {
                docs.push(format!("{dir}/{name}"));
            }
        }
    }
    docs.sort();
    assert!(docs.iter().any(|d| d == "docs/review/1.0-packet.md"), "the review packet is missing");
    for doc in &docs {
        assert_no_claims(doc, &read(doc));
    }
}

// ---------------------------------------------------------------------------
// Report text

/// 2026-01-01T00:00:00Z, as in the other golden tests.
const EPOCH: &str = "1767225600";

fn aegisq(args: &[&str]) -> (Option<i32>, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_aegisq"))
        .args(args)
        .current_dir(repo())
        .env("SOURCE_DATE_EPOCH", EPOCH)
        .env("NO_COLOR", "1")
        .output()
        .expect("run aegisq");
    (out.status.code(), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

fn run_ok(args: &[&str], codes: &[i32]) -> String {
    let (code, text) = aegisq(args);
    assert!(code.is_some_and(|c| codes.contains(&c)), "aegisq {args:?} exited {code:?}:\n{text}");
    text
}

#[test]
fn report_text_makes_no_claims() {
    let dir = tempfile::tempdir().unwrap();
    let p = |name: &str| dir.path().join(name).to_string_lossy().into_owned();
    let (json, cbom, sarif, md) = (p("bank.json"), p("bank.cdx.json"), p("bank.sarif"), p("bank.md"));

    // scan: text on stdout, every other format to a file. --fail-on is not
    // given, so findings do not change the exit code.
    let text = run_ok(&["scan", "examples/simulated-bank", "--json", &json, "--cbom", &cbom, "--sarif", &sarif, "--markdown", &md], &[0]);
    assert_no_claims("scan text output", &text);
    for (what, file) in [("scan JSON", &json), ("scan CBOM", &cbom), ("scan SARIF", &sarif), ("scan Markdown", &md)] {
        assert_no_claims(what, &std::fs::read_to_string(file).unwrap());
    }

    for format in ["text", "markdown"] {
        let out = run_ok(&["diff", "tests/compat/v0.4.0/simulated-bank.json", &json, "--format", format], &[0]);
        assert_no_claims(&format!("diff {format} output"), &out);
        // The private-key fixture is always a violation, so exit 1 is expected.
        for pack in ["nist-ir-8547", "cnsa-2.0", "eu-pqc-roadmap"] {
            let policy = format!("examples/policies/{pack}.toml");
            let out = run_ok(&["policy", "check", "--policy", &policy, &json, "--as-of", "2036-01-01", "--format", format], &[1]);
            assert_no_claims(&format!("policy check {pack} {format} output"), &out);
        }
    }

    let out = run_ok(
        &[
            "classify",
            "X25519MLKEM768",
            "ML-KEM-768",
            "RSA-2048",
            "SHA1withRSA",
            "AES-256-GCM",
            "ecdh-sha2-nistp256",
            "2.16.840.1.101.3.4.3.18",
        ],
        &[0],
    );
    assert_no_claims("classify output", &out);
    let out = run_ok(&["mosca", "--data-lifetime", "25", "--migration-years", "6"], &[0]);
    assert_no_claims("mosca output", &out);
}

#[cfg(feature = "bench")]
#[test]
fn bench_sizes_text_makes_no_claims() {
    let out = run_ok(&["bench", "sizes"], &[0]);
    assert_no_claims("bench sizes output", &out);
}
