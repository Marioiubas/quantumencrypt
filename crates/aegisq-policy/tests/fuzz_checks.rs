//! The check of the fuzz target `data_policy` on the error of a refused
//! document raises no false alarm. An error names an entry by its id, and an
//! id may be any word: `flow 'db-passwd': outcome ...` has the form of an
//! assignment, and quotes no credential (found by fuzzing, 2027-01-01).

use aegisq_policy::data::{fixture::credential_shapes, format};
use aegisq_policy::fuzz::fuzz_data_policy;
use std::collections::BTreeMap;

/// Names that stand in front of a secret in an assignment.
const SECRETS: [&str; 5] = ["passwd", "db-password", "api-key", "token", "client_secret"];

/// What a value is replaced with.
const VALUES: [&str; 8] = ["\"\"", "\"two words\"", "\"*external(\"", "7", "-1", "true", "[]", "[\"two words\"]"];

/// `line` as `key = value` with another value, when it is one.
fn with_value(line: &str, value: &str) -> Option<String> {
    let (key, _) = line.split_once(" = ").filter(|_| !line.trim_start().starts_with('#'))?;
    Some(format!("{key} = {value}"))
}

/// Every value in an inline table on the line replaced, one at a time.
fn inside(line: &str, value: &str) -> Vec<String> {
    let Some(open) = line.find("{ ") else { return Vec::new() };
    let places = line[open..].match_indices(" = ").map(|(i, _)| open + i + 3);
    places
        .filter_map(|at| {
            let rest = &line[at..];
            let len = if rest.starts_with('[') { rest.find(']')? + 1 } else { rest.find([',', ' ', '}'])? };
            Some(format!("{}{value}{}", &line[..at], &rest[len..]))
        })
        .collect()
}

/// Gives every entry of `document` an id that ends like the name of a secret,
/// breaks each line in every way above, and runs the target on one input for
/// each error there is.
fn no_false_alarm(document: &str, at_least: usize) {
    let mut ids = 0;
    let lines: Vec<String> = document
        .lines()
        .map(|l| match l.strip_prefix("id = \"").and_then(|r| r.split_once('"')) {
            Some((id, rest)) => {
                ids += 1;
                format!("id = \"{id}-{}\"{rest}", SECRETS[ids % SECRETS.len()])
            }
            None => l.to_string(),
        })
        .collect();
    let mut errors = BTreeMap::new();
    let mut try_with = |n: usize, new: &[String]| {
        let text = [&lines[..n], new, &lines[n + 1..]].concat().join("\n");
        if let Err(e) = format::parse(text.as_bytes()) {
            errors.entry(e.to_string()).or_insert(text);
        }
    };
    for (n, line) in lines.iter().enumerate().filter(|(_, l)| !l.trim().is_empty() && !l.starts_with('#')) {
        try_with(n, &[]);
        try_with(n, &[line.clone(), line.clone()]);
        for value in VALUES {
            for new in with_value(line, value).into_iter().chain(inside(line, value)) {
                try_with(n, &[new]);
            }
        }
    }
    let like_an_assignment = errors.keys().filter(|e| !credential_shapes(e).is_empty()).count();
    println!("{} different errors, {like_an_assignment} with the form of an assignment", errors.len());
    for (error, text) in &errors {
        let ok = std::panic::catch_unwind(|| fuzz_data_policy(text.as_bytes())).is_ok();
        assert!(ok, "the target fails on a document refused with: {error}");
    }
    // The form that the target took for a credential does occur.
    assert!(like_an_assignment >= at_least, "{like_an_assignment} of {} errors", errors.len());
}

#[test]
fn an_org_policy() {
    no_false_alarm(include_str!("data_policy/org.policy.toml"), 20);
}

#[test]
fn a_project_policy() {
    no_false_alarm(include_str!("data_policy/support.policy.toml"), 4);
}

#[test]
fn a_waiver_file() {
    no_false_alarm(include_str!("data_policy/waivers.toml"), 4);
}
