//! Data-policy parse errors fail cleanly and never repeat the input
//! (docs/PLAN_2.0.md W1-18b-review-policy-parse; pre-review findings
//! PR-policy-parse-1, -3 and -4 in docs/review/w1-ai-prereview.md).
//!
//! A parse error names a key path (an entry by its validated id, or by its
//! index) and a fixed description. It never quotes a value, a TOML source
//! line or a credential-shaped string; a credential-shaped value is reported
//! by the name of the shape it matches. Every value here is synthetic.

use aegisq_policy::data::format;
use std::path::{Path, PathBuf};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data_policy")
}

fn fixture(name: &str) -> String {
    std::fs::read_to_string(fixtures().join(name)).unwrap()
}

fn org() -> String {
    fixture("org.policy.toml")
}

/// A marker that is valid as an id, a category, a destination id and in free
/// text, so it reaches every reference check.
const MARKER_ID: &str = "zqcnry7k3m9x2w";
/// A marker that no identifier accepts but free text does.
const MARKER_TEXT: &str = "Zq<Cnry 7k3m9x2w>";

/// A token of the `gh*_` shape, built at run time so the repository holds
/// no credential-shaped literal.
fn token() -> String {
    format!("ghp_{}", "Zq7k3m9x2wCanaryTok".repeat(2))
}

/// True when `err` contains `marker` or any 8-character substring of it,
/// ignoring case.
fn leaks(err: &str, marker: &str) -> bool {
    let err = err.to_lowercase();
    let chars: Vec<char> = marker.to_lowercase().chars().collect();
    chars.windows(8.min(chars.len())).any(|w| err.contains(&w.iter().collect::<String>()))
}

fn refused(text: &str) -> String {
    match format::parse(text.as_bytes()) {
        Ok(_) => panic!("accepted:\n{text}"),
        Err(e) => e.to_string(),
    }
}

fn assert_clean(err: &str, marker: &str, what: &str) {
    assert!(!leaks(err, marker), "{what}: the error repeats the input: {err}");
    assert!(err.lines().count() == 1 && !err.chars().any(char::is_control), "{what}: not one clean line: {err:?}");
    assert!(err.chars().count() <= 1024, "{what}: too long: {err}");
}

// ---------------------------------------------------------------------------
// PR-policy-parse-1: a multi-byte last character in `window`

#[test]
fn a_window_ending_in_a_multi_byte_character_is_an_error_not_a_panic() {
    let o = org();
    for w in ["1é", "é", "1h́", "١h", "1ｈ", "10\u{1F600}", "\u{0301}", "1\u{00A0}h", "h1", "", "99999999h", "0h", "32d"] {
        let text = o.replacen("window = \"1h\"", &format!("window = \"{w}\""), 1);
        assert!(text.contains(&format!("window = \"{w}\"")));
        let err = refused(&text);
        assert!(err.contains("window"), "{w:?}: {err}");
    }
    // The valid forms still parse.
    for w in ["1s", "90m", "24h", "31d", "2678400s"] {
        let text = o.replacen("window = \"1h\"", &format!("window = \"{w}\""), 1);
        format::parse(text.as_bytes()).unwrap_or_else(|e| panic!("{w}: {e}"));
    }
}

// ---------------------------------------------------------------------------
// PR-policy-parse-3: errors never echo source lines or values

/// Paths to every string leaf (and string array element) of a document.
fn string_leaves(v: &toml::Value, path: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
    match v {
        toml::Value::String(_) => out.push(path.clone()),
        toml::Value::Table(t) => {
            for (k, v) in t {
                path.push(k.clone());
                string_leaves(v, path, out);
                path.pop();
            }
        }
        toml::Value::Array(a) => {
            for (i, v) in a.iter().enumerate() {
                path.push(format!("#{i}"));
                string_leaves(v, path, out);
                path.pop();
            }
        }
        _ => {}
    }
}

fn at<'a>(v: &'a mut toml::Value, path: &[String]) -> &'a mut toml::Value {
    let mut cur = v;
    for p in path {
        cur = match p.strip_prefix('#') {
            Some(i) => &mut cur.as_array_mut().unwrap()[i.parse::<usize>().unwrap()],
            None => cur.as_table_mut().unwrap().get_mut(p).unwrap(),
        };
    }
    cur
}

#[test]
fn no_parse_error_repeats_a_value_placed_in_any_string_field() {
    let mut checked = 0;
    for source in [org(), fixture("support.policy.toml"), fixture("waivers.toml")] {
        let root: toml::Value = toml::from_str(&source).unwrap();
        let mut leaves = Vec::new();
        string_leaves(&root, &mut Vec::new(), &mut leaves);
        assert!(leaves.len() > 5);
        for path in leaves {
            // An entry's own id is its key path once it is a valid id, so it
            // gets only the marker that no id accepts.
            let markers: &[&str] = if path.last().is_some_and(|k| k == "id") { &[MARKER_TEXT] } else { &[MARKER_ID, MARKER_TEXT] };
            for marker in markers {
                let mut copy = root.clone();
                *at(&mut copy, &path) = toml::Value::String((*marker).to_string());
                let text = toml::to_string(&copy).unwrap();
                if let Err(e) = format::parse(text.as_bytes()) {
                    assert_clean(&e.to_string(), marker, &format!("{path:?} = {marker:?}"));
                    checked += 1;
                }
            }
        }
    }
    assert!(checked > 40, "too few refusals were checked: {checked}");
}

#[test]
fn no_parse_error_repeats_a_key_a_date_or_a_toml_source_line() {
    let o = org();
    let cases: Vec<(String, &str)> = vec![
        // TOML syntax errors: toml would print the source line.
        (o.replacen("credential_ref = \"openai-eu-prod\"", &format!("credential_ref = {MARKER_ID}"), 1), MARKER_ID),
        (o.replacen("credential_ref = \"openai-eu-prod\"", &format!("credential_ref = \"{MARKER_TEXT}"), 1), MARKER_TEXT),
        (format!("{o}\n{MARKER_ID} {MARKER_ID}\n"), MARKER_ID),
        (format!("{MARKER_ID} = [\n{o}"), MARKER_ID),
        // Unknown keys, at the root and in a table.
        (o.replacen("default_class = ", &format!("{MARKER_ID} = 1\ndefault_class = "), 1), MARKER_ID),
        (o.replacen("[crypto.mosca]", &format!("[crypto.mosca]\n{MARKER_ID} = 1"), 1), MARKER_ID),
        (o.replacen("[class.public]", &format!("[class.{MARKER_ID}]"), 1), MARKER_ID),
        // Wrong types and unknown variants.
        (o.replacen("default_class = \"confidential\"", &format!("default_class = \"{MARKER_ID}\""), 1), MARKER_ID),
        (o.replacen("max_distinct_entities = 200", &format!("max_distinct_entities = \"{MARKER_ID}\""), 1), MARKER_ID),
        (o.replacen("max_bytes = \"50MB\"", &format!("max_bytes = \"{MARKER_ID}\""), 1), MARKER_ID),
        (o.replacen("window = \"1h\"", &format!("window = \"{MARKER_ID}\""), 1), MARKER_ID),
        // Dates, as strings and as TOML dates.
        (o.replacen("declared_on = 2026-11-30", &format!("declared_on = \"{MARKER_ID}\""), 1), MARKER_ID),
        (o.replacen("declared_on = 2026-11-30", "declared_on = \"2026-02-31\"", 1), "2026-02-31"),
        (o.replacen("declared_on = 2026-11-30", "declared_on = 2026-02-31", 1), "2026-02-31"),
        (o.replacen("declared_on = 2026-11-30", "declared_on = 2026-11-30T10:00:00Z", 1), "2026-11-30T10"),
        // Map keys that are not destinations.
        (o.replacen("\"openai-eu-gpt\" = \"internal-llm\"", &format!("\"{MARKER_TEXT}\" = \"internal-llm\""), 1), MARKER_TEXT),
        // A crypto rule, which the v1 rule loader checks.
        (
            o.replacen("match = { family = [\"sha1\"] }", &format!("match = {{ family = [\"sha1\"], path = [\"{MARKER_ID}[\"] }}"), 1),
            MARKER_ID,
        ),
        (o.replacen("severity = \"critical\"", &format!("severity = \"{MARKER_ID}\""), 1), MARKER_ID),
        (o.replacen("id = \"no-sha1\"", &format!("id = \"{MARKER_TEXT}\""), 1), MARKER_TEXT),
    ];
    for (text, marker) in cases {
        assert!(text.contains(marker), "the case does not place {marker:?}");
        let err = refused(&text);
        assert_clean(&err, marker, marker);
    }
    // A syntax error still says where.
    let err = refused(&o.replacen("credential_ref = \"openai-eu-prod\"", &format!("credential_ref = {MARKER_ID}"), 1));
    assert!(err.contains("line "), "{err}");
}

// ---------------------------------------------------------------------------
// PR-policy-parse-4: a credential-shaped value is refused by shape name

#[test]
fn a_token_shaped_credential_ref_is_refused_by_shape_name_only() {
    let o = org();
    let t = token();
    let text = o.replacen("credential_ref = \"openai-eu-prod\"", &format!("credential_ref = \"{t}\""), 1);
    let err = refused(&text);
    assert!(err.contains("provider-api-key"), "{err}");
    assert!(err.contains("credential_ref"), "{err}");
    assert_clean(&err, &t, "credential_ref");
}

#[test]
fn credential_shaped_text_anywhere_is_refused_without_repeating_it() {
    let o = org();
    let t = token();
    // Escaped so that only the decoded value has the shape.
    let escaped = format!("\\u0067{}", &t[1..]);
    let cases = [
        o.replacen("credential_ref = \"openai-eu-prod\"", &format!("credential_ref = {t}"), 1),
        o.replacen("credential_ref = \"openai-eu-prod\"", &format!("credential_ref = \"{escaped}\""), 1),
        o.replacen("description = \"Published material\"", &format!("description = \"key {t} here\""), 1),
        o.replacen("name = \"Corp data", &format!("name = \"{t} Corp data"), 1),
        o.replacen("\"Corp-Restricted\" = \"restricted\"", &format!("\"{t}\" = \"restricted\""), 1),
        format!("{o}\n# {t}\n"),
        fixture("waivers.toml").replacen("ticket = \"SEC-481\"", &format!("ticket = \"{t}\""), 1),
        fixture("support.policy.toml").replacen("name = \"Support", &format!("name = \"{t} Support"), 1),
    ];
    for text in cases {
        let err = refused(&text);
        assert!(err.contains("provider-api-key"), "{err}");
        assert!(err.contains("credential"), "{err}");
        assert_clean(&err, &t, "credential-shaped text");
    }
    // The fixtures themselves carry no credential shape.
    for name in ["org.policy.toml", "support.policy.toml", "waivers.toml", "support.effective.toml"] {
        format::parse(fixture(name).as_bytes()).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

#[test]
fn a_name_that_merely_mentions_a_credential_still_parses() {
    // The shapes match values, not words about them.
    let o = org();
    for (from, to) in [
        ("credential_ref = \"openai-eu-prod\"", "credential_ref = \"openai-api-key-eu\""),
        ("description = \"Published material\"", "description = \"Never holds an API key, a bearer token or a password\""),
    ] {
        let text = o.replacen(from, to, 1);
        format::parse(text.as_bytes()).unwrap_or_else(|e| panic!("{to}: {e}"));
    }
}

// ---------------------------------------------------------------------------
// The review of 2026-12-23: F11, F12, F14, F15

#[test]
fn f11_no_parse_error_repeats_a_value_or_key_with_quotes_in_it() {
    let o = org();
    let mut checked = 0;
    for q in ["\\\"", "`", "'", "\\\\", "\\\", expected ", "`, expected `", " expected `", ", there are no "] {
        let v = format!("ab{q}{MARKER_ID}{q}yz");
        for text in [
            o.replacen("default_class = \"confidential\"", &format!("default_class = \"{v}\""), 1),
            o.replacen("default = \"", &format!("default = \"{v}"), 1),
            o.replacen("max_distinct_entities = 200", &format!("max_distinct_entities = \"{v}\""), 1),
            o.replacen("max_bytes = \"50MB\"", &format!("max_bytes = \"{v}\""), 1),
            o.replacen("declared_on = 2026-11-30", &format!("declared_on = \"{v}\""), 1),
            o.replacen("default_class = ", &format!("\"{v}\" = 1\ndefault_class = "), 1),
            o.replacen("default_class = ", &format!("\"{v}\" = 1\n\"{v}\" = 2\ndefault_class = "), 1),
            o.replacen("default_class = ", &format!("\"{v}\" = 1\n\"{v}\".x = 2\ndefault_class = "), 1),
            o.replacen("[class.public]", &format!("[class.\"{v}\"]"), 1),
            o.replacen("severity = \"critical\"", &format!("severity = \"{v}\""), 1),
            o.replacen("match = { family = [\"sha1\"] }", &format!("match = {{ family = [\"sha1\"], \"{v}\" = 1 }}"), 1),
            o.replacen("[crypto.mosca]", &format!("[crypto.mosca]\n\"{v}\" = 1"), 1),
        ] {
            assert!(text.contains(MARKER_ID), "the case does not place the marker");
            assert_clean(&refused(&text), MARKER_ID, &v);
            checked += 1;
        }
    }
    assert_eq!(checked, 96);
}

/// U10b-4: for a table header, `toml` gives the kind on a second line, and
/// the message was kept with the key.
#[test]
fn f11_a_table_header_given_twice_names_no_key() {
    let k = format!("Synthetic-{MARKER_ID}");
    for q in ["", "`", "'", "\\\"", "\\n", "\\nx "] {
        let k = format!("\"{q}{k}{q}\"");
        for tail in [
            format!("[{k}]\n[{k}]\n"),
            format!("[a.{k}]\n[a.{k}]\n"),
            format!("[{k}.a]\nx = 1\n[{k}.a]\n"),
            format!("[[{k}]]\n[{k}]\n"),
            format!("[{k}]\n[[{k}]]\n"),
            format!("[a]\n{k} = 1\n[a.{k}]\n"),
            format!("[a]\n{k} = 1\n[a.{k}.b]\n"),
            format!("[a]\n{k}.b = 1\n[a.{k}]\n"),
            format!("[a]\nx = {{ {k} = 1, {k} = 2 }}\n"),
            format!("[a]\nx = {{ {k} = 1, {k}.b = 2 }}\n"),
        ] {
            let errs = [refused(&format!("{}\n{tail}", org())), aegisq_policy::Policy::from_toml(&tail).unwrap_err().to_string()];
            for err in errs {
                assert_clean(&err, MARKER_ID, &tail);
                assert!(err.contains("duplicate key") || err.contains("dotted key"), "{tail}: {err}");
            }
        }
    }
}

#[test]
fn f11_a_table_named_like_a_credential_is_not_repeated_for_its_children() {
    let t = token();
    let text = format!("{}\n[\"{t}\"]\nx = \"key {t}\"\n", org());
    let err = refused(&text);
    assert!(err.contains("provider-api-key"), "{err}");
    assert_clean(&err, &t, "a credential-shaped table name");
}

#[test]
fn f12_a_long_message_is_scrubbed_in_linear_time() {
    // The review's key: every quote in it once searched the whole message
    // again, about 40 s for 1 MiB in a release build.
    let quotes = "'".repeat(900_000);
    let start = std::time::Instant::now();
    let err = refused(&org().replacen("default_class = ", &format!("\"a` {quotes}\" = 1\ndefault_class = "), 1));
    let took = start.elapsed();
    assert!(err.chars().count() <= 1024 && !err.contains("''"), "{err}");
    assert!(took.as_secs() < 30, "{took:?}");
}

#[test]
fn f14_a_policy_with_too_many_patterns_is_refused_quickly() {
    // 924 kB with 80,000 patterns took 1.4 s for every part of a request.
    let mut text = org();
    for b in 0..200 {
        let globs: Vec<String> = (0..256).map(|i| format!("\"{b}-{i}*\"")).collect();
        text += &format!("\n[[source]]\nid = \"many-{b}\"\nmatch = {{ db = [{}] }}\nclass = \"internal\"\n", globs.join(", "));
    }
    let start = std::time::Instant::now();
    let err = refused(&text);
    assert!(err.contains("different patterns with a wildcard"), "{err}");
    assert!(start.elapsed().as_secs() < 30, "{:?}", start.elapsed());
}

#[test]
fn f15_an_endpoint_and_a_host_have_one_spelling() {
    for e in [
        "a.invalid:443/v1/..",
        "a.invalid:443/v1/../x",
        "a.invalid:443/./v1",
        "a.invalid:443/v1/./x",
        "a.invalid:443//evil",
        "a.invalid:443//",
        "a.invalid:443/v1//",
        "a.invalid:443/v1/\u{202e}x",
        "a.invalid:443/%2e%2e",
        "a.invalid:00443",
        "a.invalid:0443",
        "a.invalid:+443",
        "127.1:443",
        "0x7f.1:443",
        "0177.0.0.1:443",
        "2130706433:443",
        "999.999.999.999:443",
        "[0:0:0:0:0:0:0:1]:443",
        "[::0001]:443",
        // U10b-10: a second spelling of `a.invalid:443` and of 1.2.3.4, and
        // labels that stand for no name.
        "a.invalid:443/",
        "[::ffff:1.2.3.4]:443",
        "xn--a.invalid:443",
        "xn--.invalid:443",
    ] {
        assert!(!format::valid_endpoint(e), "{e:?}");
    }
    for h in ["127.1", "0x7f.1", "0x7f000001", "2130706433", "999.1.1.1", "1.2.3", "a.1", "", "xn--a", "a.xn--a-", "xn--99999999", "xn--a0"]
    {
        assert!(!format::valid_host(h), "{h:?}");
    }
    for e in ["a.invalid:443", "a.invalid:8443/v1", "a.invalid:443/v1/", "a.invalid:443/v1/..x", "10.0.0.1:443", "[::1]:443"] {
        assert!(format::valid_endpoint(e), "{e:?}");
    }
    for h in [
        "a.invalid",
        "1a.invalid",
        "3com",
        "10.0.0.1",
        "xn--bcher-kva.invalid",
        "xn--p1ai",
        "xn--n3h.invalid",
        "xn--fiqs8s",
        "xn--wgv71a119e.invalid",
    ] {
        assert!(format::valid_host(h), "{h:?}");
    }
}

#[test]
fn u10b_10_every_refusal_says_something() {
    // A control character gave `invalid data-policy file:  (line 213)`.
    let o = org();
    for c in ['\u{1}', '\u{7f}', '\u{0}', '\r'] {
        for text in
            [format!("{o}{c}\n"), format!("{o}name{c} = 1\n"), format!("{o}# {c} x\n"), format!("{o}x = \"{c}\"\n"), format!("{c}{o}")]
        {
            let Err(e) = format::parse(text.as_bytes()) else { continue };
            let msg = e.to_string();
            let said = msg.trim_start_matches("invalid data-policy file:").trim();
            assert!(said.len() > 12 && !said.starts_with("(line"), "{c:?}: {msg}");
        }
    }
}

#[test]
fn f15_a_waiver_longer_than_max_days_is_refused_when_it_is_read() {
    let waiver = |until: &str| {
        format!(
            "\n[[waiver]]\nid = \"long\"\nloosens = \"flow\"\ngrant = {{ outcome = \"allow\" }}\napproved_by = \"T\"\nreason = \"r\"\n\
             granted_on = 2027-01-01\nuntil = {until}\n"
        )
    };
    let o = org();
    let max: i64 = o.lines().find_map(|l| l.strip_prefix("max_days = ")).unwrap().parse().unwrap();
    let day = |n: i64| {
        let d = time::macros::date!(2027 - 01 - 01) + time::Duration::days(n);
        format!("{:04}-{:02}-{:02}", d.year(), u8::from(d.month()), d.day())
    };
    format::parse((o.clone() + &waiver(&day(max))).as_bytes()).unwrap_or_else(|e| panic!("{e}"));
    for until in [day(max + 1), "9999-12-31".to_string()] {
        let err = refused(&(o.clone() + &waiver(&until)));
        assert!(err.contains(&format!("more than {max}")) && err.contains("long"), "{err}");
    }
}
