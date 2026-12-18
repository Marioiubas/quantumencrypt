//! `cargo xtask policy-packs`: check the example regulatory timeline packs
//! in examples/policies/.
//!
//!     cargo xtask policy-packs [--release] [--dir DIR] [--schema FILE] [PACK.toml ...]
//!
//! The packs are `aegisq policy check` rule files (docs/POLICY.md) that map
//! published transition timelines to rules. They are examples, never loaded
//! by default, and every entry must be traceable to its source. For each
//! pack (every *.toml in --dir, examples/policies/ by default, or the files
//! named) this checks that:
//!   - the file is at most 1 MiB of UTF-8 TOML (the cap `aegisq policy check`
//!     applies) and is valid against schemas/aegisq-policy-rules.v1.schema.json;
//!   - its header comment says 'mapping, not legal advice; verify against source';
//!   - it has at least one rule, and rule ids are unique;
//!   - every rule is dated (`after`) and has an https `source`, a `retrieved`
//!     date that is not in the future, a non-empty `quote` of the source
//!     sentence, and a `verified_by` key;
//!   - while any `verified_by` is empty, the pack's `name` says UNREVIEWED, so
//!     every `policy check` output is labelled.
//!
//! With --release it also fails while any `verified_by` is empty: a person,
//! not a tool, fills it in after checking the entry against its source.
//!
//! Nothing is fetched: the source links are for people, and the schema
//! validator is built without its HTTP and file resolvers, so a `$ref`
//! outside the schema is an error, never a fetch. "Today" is the UTC date.
//!
//! Exit status: 0 every pack passes, 1 a pack fails a check, 2 usage or
//! setup error (an unreadable file, no packs found, a missing or malformed
//! schema).

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde_json::Value as Json;
use toml::Value as Toml;

/// The cap `aegisq policy check` applies to rule files.
pub const MAX_PACK_BYTES: u64 = 1024 * 1024;
const MAX_SCHEMA_BYTES: u64 = 8 * 1024 * 1024;
const DISCLAIMER: &str = "mapping, not legal advice; verify against source";
const UNREVIEWED: &str = "UNREVIEWED";

const HELP: &str = "usage: cargo xtask policy-packs [--release] [--dir DIR] [--schema FILE] [PACK.toml ...]

Check the example regulatory timeline packs in examples/policies/.

options:
  --dir DIR      directory of packs (default: examples/policies)
  --schema FILE  the rule file schema (default: schemas/aegisq-policy-rules.v1.schema.json)
  --release      also fail while any verified_by is empty";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap_or(Path::new(".")).to_path_buf()
}

/// At most limit + 1 bytes of path, so an oversized file is never read whole.
fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut data = Vec::new();
    file.take(limit + 1).read_to_end(&mut data).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    Ok(data)
}

fn load_schema(path: &Path) -> Result<jsonschema::Validator, String> {
    let shown = path.display();
    let data = read_bounded(path, MAX_SCHEMA_BYTES)?;
    if data.len() as u64 > MAX_SCHEMA_BYTES {
        return Err(format!("schema {shown} is larger than {MAX_SCHEMA_BYTES} bytes"));
    }
    let schema: Json = serde_json::from_slice(&data).map_err(|e| format!("schema {shown} is not JSON: {e}"))?;
    jsonschema::draft202012::meta::validate(&schema).map_err(|e| format!("schema {shown} is not a valid JSON Schema: {e}"))?;
    jsonschema::draft202012::options()
        .offline()
        .should_validate_formats(true)
        .build(&schema)
        .map_err(|e| format!("schema {shown} cannot be used: {e}"))
}

/// The comment lines before the first line of TOML.
fn header(text: &str) -> String {
    let mut lines = vec![];
    for line in text.lines() {
        let line = line.trim();
        if !line.is_empty() && !line.starts_with('#') {
            break;
        }
        lines.push(line.trim_start_matches('#').trim());
    }
    lines.join(" ")
}

/// TOML values as the JSON the rule schema describes (dates as strings).
fn as_json(value: &Toml) -> Result<Json, String> {
    Ok(match value {
        Toml::String(s) => Json::String(s.clone()),
        Toml::Integer(i) => Json::from(*i),
        Toml::Float(f) => Json::Number(serde_json::Number::from_f64(*f).ok_or_else(|| format!("{f} is not a finite number"))?),
        Toml::Boolean(b) => Json::Bool(*b),
        // A date with a time does not match the schema's `date` format.
        Toml::Datetime(d) => Json::String(d.to_string()),
        Toml::Array(a) => Json::Array(a.iter().map(as_json).collect::<Result<_, _>>()?),
        Toml::Table(t) => Json::Object(t.iter().map(|(k, v)| Ok((k.clone(), as_json(v)?))).collect::<Result<_, String>>()?),
    })
}

/// A value as text: strings as they are, anything else as TOML writes it.
fn text(value: Option<&Toml>) -> String {
    match value {
        None => String::new(),
        Some(Toml::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

/// A local date (no time, no offset) as (year, month, day).
fn date_of(value: &Toml) -> Option<(u16, u8, u8)> {
    match value {
        Toml::Datetime(d) if d.time.is_none() && d.offset.is_none() => d.date.map(|d| (d.year, d.month, d.day)),
        _ => None,
    }
}

/// Problems with one rule's provenance (the schema has checked its shape).
fn check_rule(rule: &toml::Table, today: (u16, u8, u8), release: bool) -> Vec<String> {
    let mut problems = vec![];
    let rid = rule.get("id").map_or_else(|| "<no id>".to_string(), |v| text(Some(v)));
    if !rule.contains_key("after") {
        problems.push(format!("rule {rid}: no `after` date; every entry of a timeline pack is dated"));
    }
    match rule.get("source") {
        None => problems.push(format!("rule {rid}: no `source` URL")),
        Some(Toml::String(s)) if s.is_empty() => problems.push(format!("rule {rid}: no `source` URL")),
        Some(Toml::String(s)) if s.len() > "https://".len() && s.starts_with("https://") => {}
        Some(_) => problems.push(format!("rule {rid}: `source` must be an https link")),
    }
    match rule.get("retrieved") {
        None => problems.push(format!("rule {rid}: no `retrieved` date")),
        Some(v) => {
            if let Some(d) = date_of(v).filter(|d| *d > today) {
                problems.push(format!("rule {rid}: `retrieved` {:04}-{:02}-{:02} is in the future", d.0, d.1, d.2));
            }
        }
    }
    if !matches!(rule.get("quote"), Some(Toml::String(q)) if !q.trim().is_empty()) {
        problems.push(format!("rule {rid}: no `quote` of the source sentence"));
    }
    match rule.get("verified_by") {
        None => problems.push(format!("rule {rid}: no `verified_by` key (write verified_by = \"\" until a person has checked it)")),
        Some(v) if release && text(Some(v)).trim().is_empty() => {
            problems.push(format!("rule {rid}: `verified_by` is empty; a person must check the entry against its source before a release"))
        }
        Some(_) => {}
    }
    problems
}

/// Problems with one pack, and the number of its unverified rules.
fn check_pack(path: &Path, validator: &jsonschema::Validator, today: (u16, u8, u8), release: bool) -> Result<(Vec<String>, usize), String> {
    let data = read_bounded(path, MAX_PACK_BYTES)?;
    if data.len() as u64 > MAX_PACK_BYTES {
        return Ok((vec![format!("the file is larger than {MAX_PACK_BYTES} bytes")], 0));
    }
    let Ok(text_) = String::from_utf8(data) else { return Ok((vec!["the file is not UTF-8".into()], 0)) };
    let pack = match text_.parse::<toml::Table>() {
        Ok(p) => p,
        Err(e) => return Ok((vec![format!("not valid TOML: {}", e.to_string().trim_end())], 0)),
    };
    let mut problems = vec![];
    if !header(&text_).to_lowercase().contains(DISCLAIMER) {
        problems.push(format!("the header comment must say '{DISCLAIMER}'"));
    }
    match as_json(&Toml::Table(pack.clone())) {
        Err(e) => problems.push(format!("schema: <root>: {e}")),
        Ok(doc) => {
            let mut errors: Vec<(String, String)> = validator
                .iter_errors(&doc)
                .map(|e| {
                    let at = e.instance_path().to_string();
                    let at = at.trim_start_matches('/');
                    (if at.is_empty() { "<root>".to_string() } else { at.to_string() }, e.to_string())
                })
                .collect();
            errors.sort();
            problems.extend(errors.into_iter().map(|(at, why)| format!("schema: {at}: {why}")));
        }
    }
    let rules: Vec<&toml::Table> = match pack.get("rule") {
        Some(Toml::Array(a)) => a.iter().filter_map(Toml::as_table).collect(),
        _ => vec![],
    };
    if rules.is_empty() {
        problems.push("the pack has no rules".into());
    }
    let mut seen: Vec<Option<&Toml>> = vec![];
    for rule in &rules {
        let rid = rule.get("id");
        if seen.contains(&rid) {
            problems.push(format!("duplicate rule id {}", rid.map_or("None".to_string(), |v| text(Some(v)))));
        }
        seen.push(rid);
        problems.extend(check_rule(rule, today, release));
    }
    let unverified = rules.iter().filter(|r| text(r.get("verified_by")).trim().is_empty()).count();
    if unverified > 0 && !text(pack.get("name")).contains(UNREVIEWED) {
        problems.push(format!("{unverified} rule(s) are unverified, so the pack's `name` must say {UNREVIEWED}"));
    }
    Ok((problems, unverified))
}

struct Options {
    packs: Vec<PathBuf>,
    dir: PathBuf,
    schema: PathBuf,
    release: bool,
}

fn parse(args: Vec<String>) -> Result<Option<Options>, String> {
    let root = repo();
    let mut opts = Options {
        packs: vec![],
        dir: root.join("examples/policies"),
        schema: root.join("schemas/aegisq-policy-rules.v1.schema.json"),
        release: false,
    };
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        let mut value = |name: &str| inline.clone().or_else(|| args.next()).ok_or(format!("{name} needs a value"));
        match flag.as_str() {
            "--release" if inline.is_none() => opts.release = true,
            "--dir" => opts.dir = value("--dir")?.into(),
            "--schema" => opts.schema = value("--schema")?.into(),
            "-h" | "--help" => return Ok(None),
            f if f.starts_with('-') && f != "-" => return Err(format!("unknown argument: {arg}")),
            _ => opts.packs.push(arg.into()),
        }
    }
    Ok(Some(opts))
}

/// Today's UTC date.
fn today() -> (u16, u8, u8) {
    let d = time::OffsetDateTime::now_utc().date();
    (d.year() as u16, d.month() as u8, d.day())
}

/// Runs the command with its output streams and the date taken as today.
pub fn run(args: Vec<String>, today: (u16, u8, u8), out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let opts = match parse(args) {
        Ok(Some(o)) => o,
        Ok(None) => {
            let _ = writeln!(out, "{HELP}");
            return 0;
        }
        Err(why) => {
            let _ = writeln!(err, "error: {why}\n{HELP}");
            return 2;
        }
    };
    let paths = if opts.packs.is_empty() {
        let mut found: Vec<PathBuf> = std::fs::read_dir(&opts.dir)
            .map(|d| d.filter_map(Result::ok).map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "toml")).collect())
            .unwrap_or_default();
        found.sort();
        found
    } else {
        opts.packs
    };
    if paths.is_empty() {
        let _ = writeln!(err, "error: no packs (*.toml) in {}", opts.dir.display());
        return 2;
    }
    let setup = load_schema(&opts.schema).and_then(|v| match paths.iter().find(|p| !p.is_file()) {
        Some(p) => Err(format!("cannot read {}: not a file", p.display())),
        None => Ok(v),
    });
    let validator = match setup {
        Ok(v) => v,
        Err(e) => {
            let _ = writeln!(err, "error: {e}");
            return 2;
        }
    };
    let root = repo();
    let mut failed = 0;
    for path in &paths {
        let name = std::path::absolute(path)
            .ok()
            .and_then(|abs| abs.strip_prefix(&root).ok().map(|r| r.display().to_string()))
            .unwrap_or_else(|| path.display().to_string());
        let (problems, unverified) = match check_pack(path, &validator, today, opts.release) {
            Ok(r) => r,
            Err(e) => {
                let _ = writeln!(err, "error: {e}");
                return 2;
            }
        };
        if problems.is_empty() {
            let note =
                if unverified > 0 { format!(", {unverified} not yet verified by a person") } else { ", every entry verified".into() };
            let _ = writeln!(out, "OK: {name}{note}");
        } else {
            for p in &problems {
                let _ = writeln!(out, "  {name}: {p}");
            }
            let _ = writeln!(out, "INVALID: {name} ({} problem(s))", problems.len());
            failed += 1;
        }
    }
    if failed > 0 {
        let why = if opts.release { " (--release requires every verified_by to be filled in by a person)" } else { "" };
        let _ = writeln!(out, "{failed} pack(s) failed{why}");
    }
    u8::from(failed > 0)
}

/// Runs the command; returns the exit status.
pub fn main(args: Vec<String>) -> u8 {
    run(args, today(), &mut std::io::stdout(), &mut std::io::stderr())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PACKS: [&str; 3] = ["cnsa-2.0.toml", "eu-pqc-roadmap.toml", "nist-ir-8547.toml"];
    const TODAY: (u16, u8, u8) = (2026, 12, 18);

    const GOOD: &str = r#"# Example pack for the checker's tests.
# Mapping, not legal advice; verify against source.
schema_version = 1
name = "Test pack (UNREVIEWED)"

[[rule]]
id = "test-rule"
description = "No RSA after 2030"
match = { family = ["rsa"] }
after = 2030-12-31
severity = "medium"
source = "https://example.org/standard.pdf"
retrieved = 2026-12-07
quote = "RSA will be deprecated after 2030."
verified_by = ""
"#;

    struct Tmp(crate::common::TempDir);

    impl Tmp {
        fn new(name: &str) -> Self {
            Tmp(crate::common::TempDir::new(&format!("packs-{name}")))
        }

        fn write(&self, data: impl AsRef<[u8]>, name: &str) -> String {
            let path = self.0 .0.join(name);
            std::fs::write(&path, data).unwrap();
            path.display().to_string()
        }

        fn assert_fails(&self, text: impl AsRef<[u8]>, needle: &str, release: bool) {
            let path = self.write(text, "pack.toml");
            let mut args = if release { vec!["--release"] } else { vec![] };
            args.push(&path);
            let (code, out, err) = run_args(&args);
            assert_eq!(code, 1, "{out}{err}");
            assert!((out.clone() + &err).contains(needle), "{needle}: {out}{err}");
            assert!(out.contains("INVALID"), "{out}");
        }
    }

    fn run_args(args: &[&str]) -> (u8, String, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(args.iter().map(|a| a.to_string()).collect(), TODAY, &mut out, &mut err);
        (code, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
    }

    // -- the committed packs ------------------------------------------------

    #[test]
    fn the_committed_packs_are_the_three_examples() {
        let mut found: Vec<String> = std::fs::read_dir(repo().join("examples/policies"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".toml"))
            .collect();
        found.sort();
        assert_eq!(found, PACKS);
    }

    #[test]
    fn committed_packs_pass_in_normal_mode_and_fail_with_release() {
        let (code, out, err) = run_args(&[]);
        assert_eq!(code, 0, "{out}{err}");
        for name in PACKS {
            assert!(out.contains(name), "{out}");
        }
        let (code, out, err) = run_args(&["--release"]);
        assert_eq!(code, 1, "{out}{err}");
        assert!(out.contains("verified_by"), "{out}");
        for name in PACKS {
            assert!(out.contains(name), "{out}");
        }
    }

    #[test]
    fn every_committed_entry_has_a_url_a_quote_and_an_empty_verified_by() {
        for name in PACKS {
            let pack: toml::Table = std::fs::read_to_string(repo().join("examples/policies").join(name)).unwrap().parse().unwrap();
            let rules = pack["rule"].as_array().unwrap();
            assert!(!rules.is_empty(), "{name}");
            for rule in rules {
                let at = format!("{name}: {}", rule["id"]);
                assert!(rule["source"].as_str().unwrap().starts_with("https://"), "{at}");
                assert!(!rule["quote"].as_str().unwrap().trim().is_empty(), "{at}");
                assert!(rule.get("retrieved").is_some(), "{at}");
                // Filled in by a person, never by a tool or an agent.
                assert_eq!(rule["verified_by"].as_str(), Some(""), "{at}");
                assert!(rule.get("after").is_some(), "{at}: every pack entry is dated");
            }
        }
    }

    #[test]
    fn committed_packs_carry_the_disclaimer_and_avoid_claims() {
        for name in PACKS {
            let text = std::fs::read_to_string(repo().join("examples/policies").join(name)).unwrap().to_lowercase();
            assert!(text.contains(DISCLAIMER), "{name}");
            for word in ["compliant", "compliance", "certified", "audited", "fips validated"] {
                assert!(!text.contains(word), "{name} says {word:?}");
            }
        }
    }

    // -- the checker --------------------------------------------------------

    #[test]
    fn a_good_pack_passes_and_a_verified_one_passes_release() {
        let t = Tmp::new("good");
        let path = t.write(GOOD, "pack.toml");
        assert_eq!(run_args(&[&path]).0, 0);
        let (code, out, _) = run_args(&["--release", &path]);
        assert_eq!(code, 1);
        assert!(out.contains("test-rule"), "{out}");
        let verified = GOOD.replace("verified_by = \"\"", "verified_by = \"A. Person, 2027-01-15\"").replace(" (UNREVIEWED)", "");
        let path = t.write(verified, "verified.toml");
        let (code, out, err) = run_args(&["--release", &path]);
        assert_eq!(code, 0, "{out}{err}");
        assert!(out.contains("every entry verified"), "{out}");
    }

    #[test]
    fn provenance_problems_fail() {
        let t = Tmp::new("provenance");
        let cases: [(String, &str, bool); 12] = [
            (GOOD.replace("verified_by = \"\"", "verified_by = \"  \""), "verified_by", true),
            (GOOD.replace("source = \"https://example.org/standard.pdf\"\n", ""), "source", false),
            (GOOD.replace("https://example.org", "http://example.org"), "https", false),
            (GOOD.replace("quote = \"RSA will be deprecated after 2030.\"\n", ""), "quote", false),
            (GOOD.replace("\"RSA will be deprecated after 2030.\"", "\"   \""), "quote", false),
            (GOOD.replace("retrieved = 2026-12-07\n", ""), "retrieved", false),
            (GOOD.replace("retrieved = 2026-12-07", "retrieved = 2999-01-01"), "in the future", false),
            (GOOD.replace("verified_by = \"\"\n", ""), "verified_by", false),
            (GOOD.replace("after = 2030-12-31\n", ""), "after", false),
            (GOOD.replace("# Mapping, not legal advice; verify against source.\n", ""), "legal advice", false),
            (
                GOOD.replace("# Mapping, not legal advice; verify against source.\n", "")
                    + "# Mapping, not legal advice; verify against source.\n",
                "legal advice",
                false,
            ),
            (GOOD.replace(" (UNREVIEWED)", ""), "UNREVIEWED", false),
        ];
        for (text, needle, release) in cases {
            t.assert_fails(text, needle, release);
        }
    }

    #[test]
    fn retrieved_today_is_not_in_the_future() {
        let t = Tmp::new("today");
        let path = t.write(GOOD.replace("retrieved = 2026-12-07", "retrieved = 2026-12-18"), "pack.toml");
        assert_eq!(run_args(&[&path]).0, 0);
    }

    #[test]
    fn schema_problems_fail() {
        let t = Tmp::new("schema");
        t.assert_fails(GOOD.replace("verified_by = \"\"", "verified_by = \"\"\nverified = true"), "schema", false);
        t.assert_fails(GOOD.replace("severity = \"medium\"", "severity = \"urgent\""), "schema", false);
        t.assert_fails(GOOD.replace("after = 2030-12-31", "after = 2030-12-31T10:00:00Z"), "schema", false);
    }

    #[test]
    fn structural_problems_fail() {
        let t = Tmp::new("structure");
        let head = GOOD.split("[[rule]]").next().unwrap().to_string();
        t.assert_fails(head, "no rules", false);
        let rule = format!("[[rule]]{}", GOOD.split("[[rule]]").nth(1).unwrap());
        t.assert_fails(format!("{GOOD}\n{rule}"), "duplicate", false);
        t.assert_fails(format!("{GOOD}\n[[rule]\nid = \n"), "TOML", false);
        let mut latin1 = GOOD.as_bytes().to_vec();
        latin1.extend_from_slice(b"# \xff\xfe\n");
        t.assert_fails(latin1, "UTF-8", false);
        t.assert_fails(format!("{GOOD}{}\n", "#".repeat(MAX_PACK_BYTES as usize + 1)), "larger than", false);
    }

    #[test]
    fn setup_errors_exit_2() {
        let t = Tmp::new("setup");
        let absent = t.0 .0.join("absent.toml").display().to_string();
        assert_eq!(run_args(&[&absent]).0, 2);
        let dir = t.0 .0.display().to_string();
        assert_eq!(run_args(&["--dir", &dir]).0, 2);
        let pack = t.write(GOOD, "pack.toml");
        let schema = t.write("{\"type\": 5}", "bad.schema.json");
        assert_eq!(run_args(&["--schema", &schema, &pack]).0, 2);
        let schema = t.write("not json", "notjson.schema.json");
        assert_eq!(run_args(&["--schema", &schema, &pack]).0, 2);
        assert_eq!(run_args(&["--bogus"]).0, 2);
    }

    #[test]
    fn a_remote_reference_is_an_error_not_a_fetch() {
        let t = Tmp::new("remote");
        let pack = t.write(GOOD, "pack.toml");
        let schema = t.write(r#"{"$ref": "https://example.org/never-fetched.json"}"#, "remote.schema.json");
        let (code, _, err) = run_args(&["--schema", &schema, &pack]);
        assert_eq!(code, 2, "{err}");
    }

    #[test]
    fn nothing_here_uses_the_network_or_starts_a_process() {
        let src = include_str!("policy_packs.rs");
        let body = &src[..src.find("#[cfg(test)]").unwrap()];
        for banned in ["std::net", "TcpStream", "std::process", "Command::new", "fs::write", "File::create"] {
            assert!(!body.contains(banned), "{banned}");
        }
    }
}
