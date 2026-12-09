//! Errors of the v1 rule loader (`aegisq policy check --policy`) never
//! repeat the input (docs/PLAN_2.0.md W1-19b-v1-leftovers).
//!
//! A rule file is refused with a key path (a rule by its index, or by its id
//! when that id is valid and matches no credential shape) and a fixed
//! description. A date, glob, rule id, approval entry or TOML source line is
//! never quoted, so a secret pasted into the wrong key does not reach
//! standard error or a CI log. Every value here is synthetic.

use aegisq_policy::rules::RuleSet;

/// A credential-shaped marker (the shape of a provider API key, made up).
const MARKER: &str = "sk-proj-Zq7cNry3K9mX2wL4vB8tH1pRfake";

fn refused(text: &str) -> String {
    match RuleSet::from_bytes(text.as_bytes()) {
        Ok(_) => panic!("rule file should be rejected:\n{text}"),
        Err(e) => e.to_string(),
    }
}

/// No 8-character piece of the marker appears in `err`.
fn assert_no_marker(err: &str, case: &str) {
    let chars: Vec<char> = MARKER.chars().collect();
    for w in chars.windows(8) {
        let piece: String = w.iter().collect();
        assert!(!err.contains(&piece), "{case}: error repeats {piece:?} of the marker: {err}");
    }
    assert!(!err.contains('\n'), "{case}: error is more than one line: {err}");
}

fn rule(body: &str) -> String {
    format!("schema_version = 1\n\n[[rule]]\n{body}\n")
}

#[test]
fn a_secret_in_a_date_never_appears_in_an_error() {
    for key in ["after", "until", "retrieved"] {
        let action = if key == "until" { "action = \"waive\"" } else { "severity = \"low\"" };
        let text = rule(&format!("id = \"r\"\ndescription = \"d\"\n{action}\npaths = [\"a\"]\n{key} = \"{MARKER}\""));
        let err = refused(&text);
        assert_no_marker(&err, key);
        assert!(err.contains("date"), "{key}: {err}");
        assert!(err.contains("line 8"), "{key}: {err}");
    }
    // A TOML date that is not a calendar date is refused without quoting it.
    let err = refused(&rule("id = \"r\"\ndescription = \"d\"\nseverity = \"low\"\npaths = [\"a\"]\nafter = 2027-02-30"));
    assert!(err.contains("line 8") && !err.contains("2027-02-30"), "{err}");
}

#[test]
fn a_secret_in_a_glob_never_appears_in_an_error() {
    for (key, line) in [
        ("paths", format!("paths = [\"[{MARKER}\"]")),
        ("scope", format!("scope = \"[{MARKER}\"")),
        ("match.algorithm", format!("match = {{ algorithm = [\"{{{MARKER}\"] }}")),
    ] {
        let err = refused(&rule(&format!("id = \"r\"\ndescription = \"d\"\nseverity = \"low\"\n{line}")));
        assert_no_marker(&err, key);
        assert!(err.contains("invalid glob") && err.contains(key), "{key}: {err}");
    }
}

#[test]
fn a_secret_in_a_rule_id_never_appears_in_an_error() {
    // Not a valid id: refused by its index.
    let err = refused(&rule(&format!("id = \"{MARKER}!\"\ndescription = \"d\"\nseverity = \"low\"\npaths = [\"a\"]")));
    assert_no_marker(&err, "invalid id");
    assert!(err.contains("rule[0]") && err.contains("id must be"), "{err}");
    // A valid id of a credential shape: a later error names the rule by its
    // index, never by that id.
    let err = refused(&rule(&format!("id = \"{MARKER}\"\ndescription = \"\"\nseverity = \"low\"\npaths = [\"a\"]")));
    assert_no_marker(&err, "credential-shaped id");
    assert!(err.contains("rule[0]") && err.contains("description is empty"), "{err}");
    let twice = format!(
        "schema_version = 1\n[[rule]]\nid = \"{MARKER}\"\ndescription = \"d\"\nseverity = \"low\"\npaths = [\"a\"]\n\
         [[rule]]\nid = \"{MARKER}\"\ndescription = \"d\"\nseverity = \"low\"\npaths = [\"a\"]\n"
    );
    let err = refused(&twice);
    assert_no_marker(&err, "duplicate id");
    assert!(err.contains("duplicate rule id") && err.contains("rule[1]"), "{err}");
    // A plain id is still named, so the error stays useful.
    let err = refused(&rule("id = \"archive-rsa\"\ndescription = \"\"\nseverity = \"low\"\npaths = [\"a\"]"));
    assert!(err.contains("rule 'archive-rsa'"), "{err}");
}

#[test]
fn a_toml_error_quotes_no_source_line_or_value() {
    // A syntax error on the marker's line: toml's excerpt would print it.
    let err = refused(&format!("schema_version = 1\n[[rule]]\nid = \"r\"\ndescription = {MARKER}\n"));
    assert_no_marker(&err, "syntax");
    assert!(err.contains("line 4"), "{err}");
    // An unknown key and an unknown enum value.
    let err = refused(&rule(&format!(
        "id = \"r\"\ndescription = \"d\"\nseverity = \"low\"\npaths = [\"a\"]\n{}x = 1",
        "sk_proj_Zq7cNry3K9mX2wL4vB8"
    )));
    assert!(err.contains("unknown field") && !err.contains("Zq7cNry3"), "{err}");
    let err = refused(&rule(&format!("id = \"r\"\ndescription = \"d\"\nseverity = \"{MARKER}\"\npaths = [\"a\"]")));
    assert_no_marker(&err, "variant");
    assert!(err.contains("unknown variant"), "{err}");
    // A wrong type.
    let err = refused(&rule(&format!("id = \"r\"\ndescription = \"d\"\nseverity = \"low\"\npaths = \"{MARKER}\"")));
    assert_no_marker(&err, "type");
}

#[cfg(feature = "ai")]
#[test]
fn a_secret_in_an_approval_list_never_appears_in_an_error() {
    for key in ["approved_hosts", "approved_mcp_servers"] {
        let err = refused(&format!("schema_version = 1\n[ai]\n{key} = [\"ok.example\", \"*{MARKER}\"]\n"));
        assert_no_marker(&err, key);
        assert!(err.contains(&format!("ai.{key}[1]")), "{key}: {err}");
    }
}
