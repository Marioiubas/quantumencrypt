//! Policy as code (`aegisq policy check`): the rule file format and its
//! evaluation over assessed findings.
//!
//! Acceptance (docs/PLAN_1.0.md, 05-02-policy):
//! * "no RSA key transport in scope Archive after 2027-06-30" fires as of
//!   2027-07-01 and not as of 2027-06-01;
//! * private-key findings are always a violation, and a rule that tries to
//!   waive them is rejected when the file is loaded;
//! * a `--policy-sha256` mismatch is refused before anything is evaluated;
//! * the rule file is size-capped and unknown keys are rejected.

use aegisq_core::{algorithm, AssetKind, CertificateInfo, Finding, KeyMaterialKind, Location, Usage};
use aegisq_policy::rules::{self, evaluate, RuleSet, RulesError, State, MAX_RULES_BYTES, PRIVATE_KEY_RULE_ID};
use aegisq_policy::{assess_all, AssessedFinding, Policy, Priority};
use serde_json::Value;
use std::path::{Path, PathBuf};
use time::macros::date;

const ARCHIVE_RULE: &str = r#"
schema_version = 1
name = "Archive key transport"

[[rule]]
id = "archive-rsa-key-transport"
description = "No RSA key transport in scope Archive after 2027-06-30"
scope = "Archive*"
match = { family = ["rsa"], usage = ["key-establishment"] }
after = 2027-06-30
severity = "high"
source = "https://example.org/internal-standard#archive"
"#;

/// The scopes of the simulated bank that matter here.
fn bank_policy() -> Policy {
    Policy::from_toml(
        r#"
[[scope]]
name = "Archive protection"
paths = ["services/archive/**"]
data_lifetime_years = 30

[[scope]]
name = "Interbank communications"
paths = ["services/interbank/**"]
"#,
    )
    .unwrap()
}

fn at(path: &str, line: usize) -> Location {
    Location { path: path.into(), line: Some(line) }
}

fn alg(a: aegisq_core::Algorithm, usage: Usage, path: &str, line: usize) -> Finding {
    Finding::new(AssetKind::Algorithm, Some(a), usage, at(path, line), "test.rule")
}

fn private_key(path: &str) -> Finding {
    Finding::new(
        AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, format: "PKCS#1 RSA".into() },
        Some(algorithm::rsa(None)),
        Usage::Unknown,
        at(path, 1),
        "pem.private-key",
    )
}

fn findings(list: Vec<Finding>) -> Vec<AssessedFinding> {
    assess_all(list, &bank_policy())
}

fn estate() -> Vec<AssessedFinding> {
    findings(vec![
        // RSA key transport in the archive: the rule's target.
        alg(algorithm::rsa(None), Usage::KeyEstablishment, "services/archive/archive.py", 16),
        // RSA key generation in the archive, usage unknown: not key transport.
        alg(algorithm::rsa(Some(3072)), Usage::Unknown, "services/archive/archive.py", 8),
        // RSA key transport outside the archive scope.
        alg(algorithm::rsa(None), Usage::KeyEstablishment, "services/interbank/gateway.go", 23),
        // Something else in the archive.
        alg(algorithm::aes(Some(256), Some("GCM")), Usage::DataEncryption, "services/archive/archive.py", 12),
    ])
}

fn load(text: &str) -> RuleSet {
    RuleSet::from_bytes(text.as_bytes()).unwrap_or_else(|e| panic!("rule file should load: {e}\n{text}"))
}

fn load_err(text: &str) -> String {
    match RuleSet::from_bytes(text.as_bytes()) {
        Ok(_) => panic!("rule file should be rejected:\n{text}"),
        Err(e) => e.to_string(),
    }
}

/// One rule around `body` (the lines after `[[rule]]`).
fn one_rule(body: &str) -> String {
    format!("schema_version = 1\n\n[[rule]]\n{body}\n")
}

fn entries_of<'a>(e: &'a rules::Evaluation, rule: &str) -> Vec<&'a rules::Entry> {
    e.entries.iter().filter(|x| &*x.rule_id == rule).collect()
}

// ---------------------------------------------------------------------------
// Deadlines

#[test]
fn archive_rule_fires_after_its_deadline_only() {
    let rs = load(ARCHIVE_RULE);
    let f = estate();

    let after = evaluate(&rs, &f, date!(2027 - 07 - 01)).unwrap();
    let hits = entries_of(&after, "archive-rsa-key-transport");
    assert_eq!(hits.len(), 1, "{hits:#?}");
    assert_eq!(hits[0].state, State::Violation);
    assert_eq!(hits[0].severity, Priority::High);
    assert_eq!(hits[0].finding.path, "services/archive/archive.py");
    assert_eq!(hits[0].finding.line, Some(16));
    assert_eq!(hits[0].deadline.as_deref(), Some("2027-06-30"));
    assert_eq!(after.summary.violations, 1);
    assert_eq!(after.violations_at_or_above(None), 1);

    let before = evaluate(&rs, &f, date!(2027 - 06 - 01)).unwrap();
    let hits = entries_of(&before, "archive-rsa-key-transport");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].state, State::Pending, "before the deadline the match is only pending");
    assert_eq!(before.summary.violations, 0);
    assert_eq!(before.summary.pending, 1);
    assert_eq!(before.violations_at_or_above(None), 0);

    // "after 2027-06-30" means strictly after: on the day itself it is pending.
    let on = evaluate(&rs, &f, date!(2027 - 06 - 30)).unwrap();
    assert_eq!(on.summary.violations, 0);
    assert_eq!(on.summary.pending, 1);
}

#[test]
fn a_rule_without_a_deadline_always_applies() {
    let rs = load(&one_rule("id = \"no-rsa\"\ndescription = \"No RSA anywhere\"\nmatch = { family = [\"rsa\"] }\nseverity = \"medium\""));
    let e = evaluate(&rs, &estate(), date!(2000 - 01 - 01)).unwrap();
    assert_eq!(e.summary.violations, 3);
    assert!(e.entries.iter().all(|x| x.state == State::Violation && x.deadline.is_none()));
}

#[test]
fn the_fail_on_threshold_counts_violations_at_or_above_it() {
    let rs = load(ARCHIVE_RULE);
    let e = evaluate(&rs, &estate(), date!(2027 - 07 - 01)).unwrap();
    assert_eq!(e.violations_at_or_above(Some(Priority::Info)), 1);
    assert_eq!(e.violations_at_or_above(Some(Priority::High)), 1);
    assert_eq!(e.violations_at_or_above(Some(Priority::Critical)), 0);
}

// ---------------------------------------------------------------------------
// Matching

#[test]
fn criteria_combine_with_and_and_list_values_with_or() {
    let rs = load(&one_rule(
        r#"id = "kt"
description = "RSA or ECDH key establishment in the interbank scope"
scope = "interbank*"
match = { family = ["rsa", "ecdh"], usage = ["key-establishment"], status = ["quantum-vulnerable"] }
severity = "high""#,
    ));
    let f = findings(vec![
        alg(algorithm::rsa(None), Usage::KeyEstablishment, "services/interbank/gateway.go", 23),
        alg(algorithm::ecdh(Some("P-256")), Usage::KeyEstablishment, "services/interbank/gateway.go", 14),
        alg(algorithm::ecdsa(Some("P-256")), Usage::Authentication, "services/interbank/gateway.go", 40),
        alg(algorithm::rsa(None), Usage::KeyEstablishment, "services/archive/archive.py", 16),
    ]);
    let e = evaluate(&rs, &f, date!(2026 - 01 - 01)).unwrap();
    let lines: Vec<Option<usize>> = e.entries.iter().map(|x| x.finding.line).collect();
    assert_eq!(e.summary.violations, 2, "{lines:?}");
    assert!(e.entries.iter().all(|x| x.finding.path == "services/interbank/gateway.go"));
}

#[test]
fn algorithm_and_path_globs_match() {
    let rs = load(&one_rule(
        r#"id = "small-rsa"
description = "No RSA-2048 or RSA-3072 under services/"
paths = ["services/**"]
match = { algorithm = ["rsa-2048", "RSA-3072"] }
severity = "low""#,
    ));
    let f = findings(vec![
        alg(algorithm::rsa(Some(3072)), Usage::Unknown, "services/archive/archive.py", 8),
        alg(algorithm::rsa(Some(2048)), Usage::Authentication, "services/identity/identity.py", 7),
        alg(algorithm::rsa(Some(4096)), Usage::Authentication, "services/identity/identity.py", 9),
        alg(algorithm::rsa(Some(2048)), Usage::Authentication, "infra/x.conf", 1),
    ]);
    let e = evaluate(&rs, &f, date!(2026 - 01 - 01)).unwrap();
    assert_eq!(e.summary.violations, 2, "{:#?}", e.entries);
}

#[test]
fn a_scope_rule_never_matches_findings_outside_every_scope() {
    let rs = load(&one_rule("id = \"any\"\ndescription = \"x\"\nscope = \"*\"\nseverity = \"low\""));
    let f = findings(vec![alg(algorithm::md5(), Usage::Integrity, "elsewhere/a.py", 1)]);
    assert_eq!(evaluate(&rs, &f, date!(2026 - 01 - 01)).unwrap().summary.violations, 0);
}

#[test]
fn certificates_match_on_their_signature_and_key_algorithms() {
    let cert = CertificateInfo {
        subject: "CN=partner".into(),
        issuer: "CN=partner".into(),
        not_before: "2020-01-01T00:00:00Z".into(),
        not_after: "2030-01-01T00:00:00Z".into(),
        remaining_years: 4.0,
        is_ca: false,
        self_signed: true,
        signature_algorithm: Some(algorithm::sha1()),
        public_key_algorithm: Some(algorithm::rsa(Some(2048))),
        public_key_bits: Some(2048),
        format: "PEM".into(),
    };
    let f =
        findings(vec![Finding::new(AssetKind::Certificate(Box::new(cert)), None, Usage::Authentication, at("pki/partner.pem", 1), "x509")]);
    let rs = load(&one_rule(
        "id = \"sha1-certs\"\ndescription = \"No SHA-1 certificates\"\nmatch = { asset = [\"certificate\"], family = [\"sha1\"] }\nseverity = \"critical\"",
    ));
    assert_eq!(evaluate(&rs, &f, date!(2026 - 01 - 01)).unwrap().summary.violations, 1);
}

// ---------------------------------------------------------------------------
// Suppressions and waivers

#[test]
fn suppressed_findings_are_listed_but_are_not_violations() {
    let mut list = vec![alg(algorithm::rsa(None), Usage::KeyEstablishment, "services/archive/archive.py", 16)];
    list[0].suppressed = Some("accepted until the 2028 archive migration".into());
    let e = evaluate(&load(ARCHIVE_RULE), &findings(list), date!(2027 - 07 - 01)).unwrap();
    assert_eq!(e.summary.violations, 0);
    assert_eq!(e.summary.suppressed, 1);
    assert_eq!(e.entries[0].state, State::Suppressed);
}

#[test]
fn a_waiver_exempts_matching_findings_until_it_expires() {
    let text = format!(
        "{ARCHIVE_RULE}\n[[rule]]\nid = \"archive-exception\"\ndescription = \"Approved exception: the archive moves in 2028\"\naction = \"waive\"\npaths = [\"services/archive/**\"]\nuntil = 2027-12-31\n"
    );
    let rs = load(&text);
    let in_force = evaluate(&rs, &estate(), date!(2027 - 07 - 01)).unwrap();
    let hits = entries_of(&in_force, "archive-rsa-key-transport");
    assert_eq!(hits[0].state, State::Waived);
    assert_eq!(hits[0].waived_by.as_deref(), Some("archive-exception"));
    assert_eq!(in_force.summary.violations, 0);
    assert_eq!(in_force.summary.waived, 1);
    assert_eq!(in_force.violations_at_or_above(None), 0);

    let expired = evaluate(&rs, &estate(), date!(2028 - 01 - 01)).unwrap();
    assert_eq!(entries_of(&expired, "archive-rsa-key-transport")[0].state, State::Violation);
    // A waiver produces no entries of its own.
    assert!(entries_of(&expired, "archive-exception").is_empty());
}

// ---------------------------------------------------------------------------
// The private-key invariant

#[test]
fn private_keys_are_always_a_violation() {
    let empty = load("schema_version = 1\n");
    let f = findings(vec![private_key("secrets/legacy-hsm-export.pem")]);
    for as_of in [date!(1990 - 01 - 01), date!(2026 - 06 - 01), date!(2100 - 01 - 01)] {
        let e = evaluate(&empty, &f, as_of).unwrap();
        let hits = entries_of(&e, PRIVATE_KEY_RULE_ID);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].state, State::Violation);
        assert_eq!(hits[0].severity, Priority::Critical);
        assert_eq!(e.violations_at_or_above(Some(Priority::Critical)), 1);
    }
}

#[test]
fn private_keys_cannot_be_suppressed_or_waived_at_evaluation() {
    // A hand-edited report that marks the private key suppressed, and a
    // broad waiver that would cover it: neither applies.
    let mut pk = private_key("secrets/key.pem");
    pk.suppressed = Some("edited in by hand".into());
    let f = findings(vec![pk]);
    let rs = load(&one_rule(
        "id = \"waive-secrets\"\ndescription = \"Everything under secrets/ is a fixture\"\naction = \"waive\"\npaths = [\"secrets/**\"]",
    ));
    let e = evaluate(&rs, &f, date!(2026 - 01 - 01)).unwrap();
    let hits = entries_of(&e, PRIVATE_KEY_RULE_ID);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].state, State::Violation);
    assert!(hits[0].waived_by.is_none());
    assert_eq!(e.summary.violations, 1);
}

#[test]
fn a_rule_that_tries_to_waive_private_keys_is_rejected_at_load() {
    for asset in ["private-key", "key-material"] {
        let err = load_err(&one_rule(&format!(
            "id = \"waive-keys\"\ndescription = \"x\"\naction = \"waive\"\nmatch = {{ asset = [\"{asset}\"] }}"
        )));
        assert!(err.contains("private-key findings cannot be waived"), "{err}");
    }
    // A rule may not reuse the built-in rule's id, or any aegisq.* id.
    for id in [PRIVATE_KEY_RULE_ID, "aegisq.other"] {
        let err = load_err(&one_rule(&format!("id = \"{id}\"\ndescription = \"x\"\nseverity = \"low\"\npaths = [\"a\"]")));
        assert!(err.contains("reserved"), "{err}");
    }
    // Denying private keys explicitly is fine (and redundant).
    load(&one_rule("id = \"keys\"\ndescription = \"x\"\nmatch = { asset = [\"private-key\"] }\nseverity = \"critical\""));
}

// ---------------------------------------------------------------------------
// Loading: bounds and strictness

#[test]
fn unknown_keys_are_rejected_at_every_level() {
    assert!(load_err("schema_version = 1\ninclude = \"other.toml\"\n").contains("unknown field"));
    assert!(load_err(
        "schema_version = 1\n[[rule]]\nid = \"a\"\ndescription = \"x\"\nseverity = \"low\"\npaths = [\"a\"]\nurl = \"https://x\"\n"
    )
    .contains("unknown field"));
    assert!(load_err(&one_rule("id = \"a\"\ndescription = \"x\"\nseverity = \"low\"\nmatch = { expression = \"family == 'rsa'\" }"))
        .contains("unknown field"));
    assert!(load_err("schema_version = 1\n[policy]\nname = \"x\"\n").contains("unknown field"));
}

#[test]
fn schema_version_must_be_1() {
    assert!(load_err("[[rule]]\nid = \"a\"\ndescription = \"x\"\n").contains("schema_version"));
    assert!(load_err("schema_version = 2\n").contains("schema_version"));
    // A wrong type is reported by line, without the value (W1-19b).
    let err = load_err("schema_version = \"1\"\n");
    assert!(err.contains("invalid type") && err.contains("(line 1)") && !err.contains("\"1\""), "{err}");
    load("schema_version = 1\n");
}

#[test]
fn values_are_checked() {
    let cases: &[(&str, &str)] = &[
        // Unknown names.
        ("id = \"a\"\ndescription = \"x\"\nseverity = \"urgent\"\npaths = [\"a\"]", "unknown variant"),
        ("id = \"a\"\ndescription = \"x\"\nseverity = \"low\"\nmatch = { family = [\"rot13\"] }", "unknown variant"),
        ("id = \"a\"\ndescription = \"x\"\nseverity = \"low\"\nmatch = { usage = [\"everything\"] }", "unknown variant"),
        ("id = \"a\"\ndescription = \"x\"\nseverity = \"low\"\nmatch = { status = [\"safe\"] }", "unknown variant"),
        ("id = \"a\"\ndescription = \"x\"\nseverity = \"low\"\nmatch = { asset = [\"wallet\"] }", "unknown variant"),
        ("id = \"a\"\ndescription = \"x\"\naction = \"ignore\"\npaths = [\"a\"]", "unknown variant"),
        // Dates.
        ("id = \"a\"\ndescription = \"x\"\nseverity = \"low\"\npaths = [\"a\"]\nafter = 2027-02-30", "(line 8)"),
        ("id = \"a\"\ndescription = \"x\"\nseverity = \"low\"\npaths = [\"a\"]\nafter = 2027-06-30T00:00:00Z", "(line 8)"),
        ("id = \"a\"\ndescription = \"x\"\nseverity = \"low\"\npaths = [\"a\"]\nafter = \"next year\"", "(line 8)"),
        ("id = \"a\"\ndescription = \"x\"\nseverity = \"low\"\npaths = [\"a\"]\nafter = 20270630", "(line 8)"),
        // Ids.
        ("id = \"\"\ndescription = \"x\"\nseverity = \"low\"\npaths = [\"a\"]", "id"),
        ("id = \"has space\"\ndescription = \"x\"\nseverity = \"low\"\npaths = [\"a\"]", "id"),
        // Globs.
        ("id = \"a\"\ndescription = \"x\"\nseverity = \"low\"\npaths = [\"[\"]", "glob"),
        ("id = \"a\"\ndescription = \"x\"\nseverity = \"low\"\nscope = \"[\"", "glob"),
        // Sources are links to read, never fetched, and must be http(s).
        ("id = \"a\"\ndescription = \"x\"\nseverity = \"low\"\npaths = [\"a\"]\nsource = \"file:///etc/passwd\"", "source"),
        ("id = \"a\"\ndescription = \"x\"\nseverity = \"low\"\npaths = [\"a\"]\nsource = \"javascript:alert(1)\"", "source"),
        // Control characters (terminal or report injection).
        ("id = \"a\"\ndescription = \"x\\u001b[2J\"\nseverity = \"low\"\npaths = [\"a\"]", "control"),
        // Fields that belong to the other action.
        ("id = \"a\"\ndescription = \"x\"\npaths = [\"a\"]", "severity"),
        ("id = \"a\"\ndescription = \"x\"\naction = \"waive\"\nseverity = \"low\"\npaths = [\"a\"]", "severity"),
        ("id = \"a\"\ndescription = \"x\"\naction = \"waive\"\nafter = 2027-01-01\npaths = [\"a\"]", "after"),
        ("id = \"a\"\ndescription = \"x\"\nseverity = \"low\"\nuntil = 2027-01-01\npaths = [\"a\"]", "until"),
        // A rule must say what it matches.
        ("id = \"a\"\ndescription = \"x\"\nseverity = \"low\"", "matches every finding"),
        ("id = \"a\"\ndescription = \"x\"\nseverity = \"low\"\nmatch = {}", "matches every finding"),
        ("id = \"a\"\ndescription = \"x\"\naction = \"waive\"", "matches every finding"),
        // Empty lists say nothing.
        ("id = \"a\"\ndescription = \"x\"\nseverity = \"low\"\nmatch = { family = [] }", "empty"),
    ];
    for (body, needle) in cases {
        let err = load_err(&one_rule(body));
        assert!(err.contains(needle), "rule body {body:?}: error {err:?} should mention {needle:?}");
    }
}

#[test]
fn rule_ids_are_unique() {
    let text = format!(
        "{ARCHIVE_RULE}\n[[rule]]\nid = \"archive-rsa-key-transport\"\ndescription = \"again\"\nseverity = \"low\"\npaths = [\"a\"]\n"
    );
    assert!(load_err(&text).contains("duplicate"));
}

#[test]
fn a_quoted_date_is_accepted_too() {
    let rs = load(&ARCHIVE_RULE.replace("after = 2027-06-30", "after = \"2027-06-30\""));
    assert_eq!(evaluate(&rs, &estate(), date!(2027 - 07 - 01)).unwrap().summary.violations, 1);
}

#[test]
fn provenance_fields_are_carried() {
    let rs = load(&one_rule(
        r#"id = "nist-ir-8547-rsa"
description = "Example: RSA deprecated"
match = { family = ["rsa"] }
severity = "medium"
after = 2030-12-31
source = "https://example.org/ir-8547"
retrieved = 2026-12-01
quote = "An example sentence quoted from the source."
verified_by = """#,
    ));
    let r = &rs.rules()[0];
    assert_eq!(r.source.as_deref(), Some("https://example.org/ir-8547"));
    assert_eq!(r.quote.as_deref(), Some("An example sentence quoted from the source."));
    assert_eq!(r.verified_by.as_deref(), Some(""));
}

#[test]
fn the_rule_file_is_size_capped() {
    let mut big = String::from("schema_version = 1\n# ");
    big.push_str(&"x".repeat(MAX_RULES_BYTES));
    big.push('\n');
    match RuleSet::from_bytes(big.as_bytes()) {
        Err(RulesError::TooLarge { .. }) => {}
        other => panic!("expected TooLarge, got {other:?}"),
    }
    assert!(RuleSet::from_bytes(b"schema_version = 1\n\xff\xfe\n").unwrap_err().to_string().contains("UTF-8"));
}

#[test]
fn reading_a_file_is_bounded_and_checks_the_digest_first() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rules.toml");
    std::fs::write(&path, ARCHIVE_RULE).unwrap();
    let digest = rules::sha256_hex(ARCHIVE_RULE.as_bytes());
    assert_eq!(digest.len(), 64);

    let rs = rules::read_file(&path, None).unwrap();
    assert_eq!(rs.sha256(), digest);
    assert_eq!(rs.name(), Some("Archive key transport"));
    // Upper-case hex is the same digest.
    rules::read_file(&path, Some(&digest.to_uppercase())).unwrap();

    let wrong = "0".repeat(64);
    match rules::read_file(&path, Some(&wrong)) {
        Err(RulesError::Digest { expected, actual }) => {
            assert_eq!(expected, wrong);
            assert_eq!(actual, digest);
        }
        other => panic!("expected a digest mismatch, got {other:?}"),
    }
    // The digest is checked before the file is parsed.
    std::fs::write(&path, "this is not toml [[[").unwrap();
    assert!(matches!(rules::read_file(&path, Some(&wrong)), Err(RulesError::Digest { .. })));
    // A malformed pin is an error of its own.
    for bad in ["abc", "zz".repeat(32).as_str(), ""] {
        assert!(matches!(rules::read_file(&path, Some(bad)), Err(RulesError::BadDigest(_))), "{bad}");
    }

    let big = dir.path().join("big.toml");
    std::fs::write(&big, vec![b'#'; MAX_RULES_BYTES + 1]).unwrap();
    assert!(matches!(rules::read_file(&big, None), Err(RulesError::TooLarge { .. })));
    assert!(matches!(rules::read_file(&dir.path().join("missing.toml"), None), Err(RulesError::Io(..))));
}

#[test]
fn malformed_input_fails_cleanly() {
    // Every truncation of a valid file, and a few kinds of garbage, give a
    // result (usually an error), never a panic.
    let valid = format!(
        "{ARCHIVE_RULE}\n[[rule]]\nid = \"w\"\ndescription = \"waiver\"\naction = \"waive\"\nmatch = {{ algorithm = [\"RSA*\"] }}\nuntil = 2027-12-31\n"
    );
    for end in 0..=valid.len() {
        if valid.is_char_boundary(end) {
            let _ = RuleSet::from_bytes(&valid.as_bytes()[..end]);
        }
    }
    let mut seed: u32 = 0x1234_5678;
    for len in [1usize, 7, 64, 513, 4096] {
        let bytes: Vec<u8> = (0..len)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                (seed & 0xff) as u8
            })
            .collect();
        let _ = RuleSet::from_bytes(&bytes);
    }
    for garbage in ["[[rule]]\n[[rule]]\n", "schema_version = 1\nrule = 5\n", "schema_version = 1\n[[rule]]\n", "= = ="] {
        assert!(RuleSet::from_bytes(garbage.as_bytes()).is_err(), "{garbage}");
    }
}

#[test]
fn too_many_rules_or_list_entries_are_refused() {
    let mut text = String::from("schema_version = 1\n");
    for i in 0..=rules::MAX_RULES {
        text.push_str(&format!("[[rule]]\nid = \"r{i}\"\ndescription = \"x\"\nseverity = \"low\"\npaths = [\"a\"]\n"));
    }
    assert!(load_err(&text).contains("rules"));
    let many: Vec<String> = (0..=rules::MAX_LIST).map(|i| format!("\"p{i}\"")).collect();
    let err = load_err(&one_rule(&format!("id = \"a\"\ndescription = \"x\"\nseverity = \"low\"\npaths = [{}]", many.join(", "))));
    assert!(err.contains("paths"), "{err}");
}

// ---------------------------------------------------------------------------
// Output

#[test]
fn entries_are_in_a_canonical_order() {
    let text =
        format!("{ARCHIVE_RULE}\n[[rule]]\nid = \"any-rsa\"\ndescription = \"x\"\nmatch = {{ family = [\"rsa\"] }}\nseverity = \"low\"\n");
    let rs = load(&text);
    let mut f = estate();
    f.push(findings(vec![private_key("secrets/k.pem")]).remove(0));
    let a = evaluate(&rs, &f, date!(2027 - 07 - 01)).unwrap();
    f.reverse();
    let b = evaluate(&rs, &f, date!(2027 - 07 - 01)).unwrap();
    assert_eq!(serde_json::to_string(&a).unwrap(), serde_json::to_string(&b).unwrap());
    // Violations first, most severe first.
    assert_eq!(&*a.entries[0].rule_id, PRIVATE_KEY_RULE_ID);
    assert_eq!(&*a.entries[1].rule_id, "archive-rsa-key-transport");
}

#[test]
fn entries_never_carry_evidence() {
    let mut f = alg(algorithm::rsa(None), Usage::KeyEstablishment, "services/archive/archive.py", 16);
    f.evidence = "EVIDENCE-MARKER-0123".into();
    f.notes.push("NOTE-MARKER-4567".into());
    let e = evaluate(&load(ARCHIVE_RULE), &findings(vec![f]), date!(2027 - 07 - 01)).unwrap();
    let json = serde_json::to_string(&e).unwrap();
    assert!(!json.contains("EVIDENCE-MARKER") && !json.contains("NOTE-MARKER"), "{json}");
}

// ---------------------------------------------------------------------------
// Published schemas

const UPDATE_VAR: &str = "AEGISQ_UPDATE_SCHEMAS";

fn schemas_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas")
}

fn check_schema(name: &str, generated: &str) {
    let path = schemas_dir().join(name);
    if std::env::var_os(UPDATE_VAR).is_some_and(|v| v == "1") {
        std::fs::write(&path, generated).unwrap();
        return;
    }
    let committed = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e} (generate it with {UPDATE_VAR}=1 cargo test -p aegisq-policy --test rules)", path.display()));
    assert!(
        committed == generated,
        "{} is out of date with the Rust types. If the change is intended, regenerate it with {UPDATE_VAR}=1 cargo test \
         -p aegisq-policy --test rules and review the diff; renaming or removing a field needs a new schema_version.",
        path.display()
    );
}

#[test]
fn rule_file_schema_is_current() {
    check_schema("aegisq-policy-rules.v1.schema.json", &rules::rules_schema());
}

#[test]
fn policy_check_schema_is_current() {
    check_schema("aegisq-policy-check.v1.schema.json", &rules::check_schema());
}

#[test]
fn schemas_pin_their_versions_and_reject_unknown_rule_keys() {
    let check: Value = serde_json::from_str(&rules::check_schema()).unwrap();
    assert_eq!(check["$schema"], "https://json-schema.org/draft/2020-12/schema");
    assert_eq!(check["properties"]["tool"]["const"], "aegisq");
    assert_eq!(check["properties"]["schema_version"]["const"], "1");
    assert_eq!(check["properties"]["format"]["const"], "aegisq-policy-check");

    let rules: Value = serde_json::from_str(&rules::rules_schema()).unwrap();
    assert_eq!(rules["properties"]["schema_version"]["const"], 1);
    assert_eq!(rules["additionalProperties"], false);
    let rule = &rules["$defs"]["Rule"];
    assert_eq!(rule["additionalProperties"], false);
    assert_eq!(rules["$defs"]["Match"]["additionalProperties"], false);
    let mut required: Vec<&str> = rule["required"].as_array().unwrap().iter().map(|r| r.as_str().unwrap()).collect();
    required.sort();
    assert_eq!(required, ["description", "id"]);
}

/// Without the `ai` feature (the default build), the AI rule keys do not
/// exist: a rule file that uses them is refused when it is loaded, as
/// AegisQ 1.0 refuses it, so `policy check` exits 2 (fails closed).
#[cfg(not(feature = "ai"))]
#[test]
fn ai_rule_keys_are_refused_without_the_ai_feature() {
    for text in [
        "schema_version = 1\n[ai]\napproved_hosts = [\"ai-gateway.internal.example\"]\n",
        "schema_version = 1\n[[rule]]\nid = \"r\"\ndescription = \"d\"\nseverity = \"low\"\nmatch = { asset = [\"ai-endpoint\"] }\n",
        "schema_version = 1\n[[rule]]\nid = \"r\"\ndescription = \"d\"\nseverity = \"low\"\nmatch = { provider = [\"openai\"] }\n",
        "schema_version = 1\n[[rule]]\nid = \"r\"\ndescription = \"d\"\nseverity = \"low\"\nmatch = { host = [\"api.openai.com\"] }\n",
        "schema_version = 1\n[[rule]]\nid = \"r\"\ndescription = \"d\"\nseverity = \"low\"\nmatch = { route = [\"gateway\"] }\n",
        "schema_version = 1\n[[rule]]\nid = \"r\"\ndescription = \"d\"\nseverity = \"low\"\nmatch = { approved = false }\n",
    ] {
        assert!(matches!(RuleSet::from_bytes(text.as_bytes()), Err(RulesError::Parse(_))), "accepted without the ai feature:\n{text}");
    }
}

// ---------------------------------------------------------------------------
// Rules that cannot work, and results that are not a pass

/// U9-F6: a rule that can match nothing is an error, one that can hardly
/// match is listed with a hint, and so is any other that matched nothing.
#[test]
fn a_rule_that_matches_nothing_is_not_silent() {
    for (paths, why) in [("''", "is empty"), ("' '", "is empty"), ("'src/'", "ends with '/'"), ("'a/**', 'src/'", "ends with '/'")] {
        for action in ["severity = 'high'", "action = 'waive'"] {
            let e = load_err(&one_rule(&format!("id = 'r'\ndescription = 'd'\npaths = [{paths}]\n{action}")));
            assert!(e.contains("rule 'r': a pattern in paths") && e.contains(why), "{e}");
        }
    }
    let rule = |id: &str, body: &str| format!("[[rule]]\nid = '{id}'\ndescription = 'd'\n{body}\n");
    let deny = |id: &str, body: &str| rule(id, &format!("severity = 'low'\n{body}"));
    let rs = load(&format!(
        "schema_version = 1\n{}{}{}{}{}",
        deny("hit", "paths = ['services/**']"),
        deny("dot", "paths = ['./services/**']"),
        deny("typo", "scope = 'Archve*'"),
        rule("waive-hit", "action = 'waive'\npaths = ['services/archive/*']\nuntil = 2020-01-01"),
        rule("waive-typo", "action = 'waive'\nmatch = { algorithm = ['RSA_2048'] }"),
    ));
    let e = evaluate(&rs, &estate(), date!(2027 - 07 - 01)).unwrap();
    let ids: Vec<(&str, bool)> = e.unmatched.iter().map(|u| (u.id.as_str(), u.hint.is_some())).collect();
    assert_eq!(ids, [("dot", true), ("typo", false), ("waive-typo", false)]);
    let doc = rules::PolicyCheck::new(&rs, None, Default::default(), e, None);
    assert!(doc.warnings.iter().any(|w| w.starts_with("rule dot matched nothing: ")), "{:?}", doc.warnings);
}

/// U9-F4: 4096 rules that match everything, in a file well under its size
/// limit, times the findings of an ordinary report.
#[test]
fn too_many_entries_are_an_error_not_an_abort() {
    let mut text = "schema_version = 1\n".to_string();
    for i in 0..4096 {
        text += &format!("[[rule]]\nid='r{i}'\ndescription='d'\npaths=['*']\nseverity='low'\n");
    }
    let f = findings((1..=200).map(|i| alg(algorithm::rsa(None), Usage::Unknown, "a.py", i)).collect());
    let e = evaluate(&load(&text), &f, date!(2027 - 07 - 01)).unwrap_err();
    assert!(matches!(e, RulesError::TooManyEntries), "{e}");
    // The text of the entries counts as well.
    let long = one_rule(&format!("id='r'\ndescription='{}'\npaths=['*']\nseverity='low'", "d".repeat(4096)));
    let f = findings((1..=70_000).map(|i| alg(algorithm::rsa(None), Usage::Unknown, "a.py", i)).collect());
    assert!(matches!(evaluate(&load(&long), &f, date!(2027 - 07 - 01)), Err(RulesError::TooManyEntries)));
}

/// U9-F1, U9-F2: what the report says about itself decides whether "no
/// violation" is a pass, and the output says so.
#[test]
fn an_incomplete_report_never_passes_and_scanned_scopes_are_named() {
    use aegisq_policy::{EvidenceCoverage, PolicyOrigin};
    let rs = load(ARCHIVE_RULE);
    let check = |coverage: Option<EvidenceCoverage>, policy_origin: Option<PolicyOrigin>| {
        let e = evaluate(&rs, &[], date!(2027 - 07 - 01)).unwrap();
        rules::PolicyCheck::new(&rs, None, rules::ReportInfo { coverage, policy_origin, ..Default::default() }, e, None)
    };
    let incomplete = || Some(EvidenceCoverage::new(false, ["1 archive could not be read".to_string()]));
    let doc = check(incomplete(), None);
    assert!(!doc.passed && doc.gate_hits() == 0);
    assert!(doc.warnings.iter().any(|w| w.contains("inconclusive: 1 archive could not be read")), "{:?}", doc.warnings);
    assert!(check(Some(EvidenceCoverage::new(true, [])), Some(PolicyOrigin::NamedFile)).passed);
    assert!(check(None, None).passed && check(None, None).warnings.is_empty());
    let doc = check(None, Some(PolicyOrigin::ScannedTree));
    assert!(doc.warnings.iter().any(|w| w.contains("1 rule(s) select findings by scope")), "{:?}", doc.warnings);
}
