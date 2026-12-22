//! `cargo xtask mutants`: mutation testing of the data-policy engine
//! (docs/MUTATION_TESTING.md).
//!
//! ```text
//! cargo xtask mutants [--jobs N] [--shard K/N] [--exclude GLOB]... [--out DIR] [--iterate]
//! cargo xtask mutants --check DIR      # gate an existing run's results
//! ```
//!
//! Runs `cargo mutants` with `.cargo/mutants.toml`, which scopes it to
//! `engine.rs` and `resolve.rs` and runs every test of aegisq-policy
//! against each mutant. Then it checks the run:
//! - every mutant the tests missed, and every one that timed out, must be
//!   listed in `docs/mutants/survivors.txt` with a reason;
//! - every mutant of the run must have a result. cargo-mutants puts a
//!   mutant whose test run was killed by a signal (out of memory, for
//!   example), or that an interrupted run never reached, in none of its
//!   lists; such a mutant counts as a survivor;
//! - a listed survivor that the tests now catch is reported as stale.
//!
//! Mutants are matched by file and description, not by line, so that an
//! unrelated edit does not unlist one. Several mutants of one function can
//! share a description (two `&&` in one function): an entry covers one
//! survivor, so a description listed once does not also cover a second
//! survivor with that description, which must be listed again.
//!
//! `--iterate` resumes an interrupted run in the same `--out` directory:
//! cargo-mutants skips the mutants that run already caught or found
//! unviable, and tests the rest (missed, timed out or never reached)
//! again against the current tests.
//!
//! A survivor's reason is the triager's claim (for example "equivalent:
//! the mutant cannot change any output"). An agent's triage is not a
//! review: the file says who triaged each entry.
//!
//! Exit status:
//! - 0: every mutant was caught or is listed;
//! - 1: an unlisted survivor, or the unmutated tree failed its tests;
//! - 2: a usage error, `cargo-mutants` not installed (a missing tool fails
//!   rather than skips), or unreadable results.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::common::{read_capped, repo, split_flag};

const USAGE: &str = "usage: cargo xtask mutants [--jobs N] [--shard K/N] [--exclude GLOB]... [--out DIR] [--iterate]
       cargo xtask mutants --check DIR";

/// The version the results in docs/MUTATION_TESTING.md were made with.
pub const CARGO_MUTANTS: &str = "27.1.0";
const SURVIVORS: &str = "docs/mutants/survivors.txt";

/// A mutant's name without its line and column, so that an edit elsewhere
/// in the file does not unlist it: `path: description`.
pub fn key(line: &str) -> Option<String> {
    let mut parts = line.splitn(4, ':');
    let (path, l, c, rest) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    if path.is_empty() || !l.chars().all(|x| x.is_ascii_digit()) || !c.chars().all(|x| x.is_ascii_digit()) {
        return None;
    }
    Some(format!("{path}:{}", rest.trim_end()))
}

/// The listed survivors: `path: description  # reason (triaged by ...)`
/// lines; blank lines and lines starting with `#` are comments. An entry
/// without a reason is an error. Each name maps to how many times it is
/// listed: one entry covers one survivor.
pub fn listed(text: &str) -> Result<BTreeMap<String, usize>, String> {
    let mut out = BTreeMap::new();
    for (n, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let Some((name, reason)) = t.split_once("  # ") else {
            return Err(format!("{SURVIVORS}:{}: no `  # reason`", n + 1));
        };
        if reason.trim().is_empty() {
            return Err(format!("{SURVIVORS}:{}: an empty reason", n + 1));
        }
        *out.entry(name.trim().to_string()).or_insert(0) += 1;
    }
    Ok(out)
}

/// The mutants in one of cargo-mutants' result lists (`missed.txt`,
/// `timeout.txt`, `caught.txt`), each with its [`key`].
fn result_lines(dir: &Path, file: &str) -> Result<Vec<(String, String)>, String> {
    let p = dir.join("mutants.out").join(file);
    if !p.exists() {
        return Ok(Vec::new());
    }
    let text = String::from_utf8(read_capped(&p, 64 << 20)?).map_err(|e| format!("{}: {e}", p.display()))?;
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| key(l).map(|k| (l.to_string(), k)).ok_or_else(|| format!("{}: not a mutant: {l}", p.display())))
        .collect()
}

/// The mutants of the run that are in none of the result lists.
fn without_result(dir: &Path, lists: &[&[(String, String)]]) -> Result<Vec<(String, String)>, String> {
    let p = dir.join("mutants.out/mutants.json");
    let bad = |e: &dyn std::fmt::Display| format!("{}: {e}", p.display());
    let all: serde_json::Value = serde_json::from_slice(&read_capped(&p, 64 << 20)?).map_err(|e| bad(&e))?;
    let done: BTreeSet<&str> = lists.iter().flat_map(|l| l.iter().map(|(line, _)| line.trim_end())).collect();
    let mut out = Vec::new();
    for m in all.as_array().ok_or_else(|| bad(&"not a list"))? {
        let name = m["name"].as_str().ok_or_else(|| bad(&"a mutant without a name"))?;
        if !done.contains(name) {
            out.push((name.to_string(), key(name).ok_or_else(|| bad(&format!("not a mutant: {name}")))?));
        }
    }
    Ok(out)
}

/// Gate the results in `dir` against the survivors list. Returns the exit
/// status and prints the summary.
pub fn check(dir: &Path, survivors: &str) -> Result<u8, String> {
    let ok = listed(survivors)?;
    let missed = result_lines(dir, "missed.txt")?;
    let timeout = result_lines(dir, "timeout.txt")?;
    let caught = result_lines(dir, "caught.txt")?;
    let unviable = result_lines(dir, "unviable.txt")?;
    let none = without_result(dir, &[&missed, &timeout, &caught, &unviable])?;
    println!(
        "mutants: {} caught, {} missed, {} timed out, {} unviable, {} without a result",
        caught.len(),
        missed.len(),
        timeout.len(),
        unviable.len(),
        none.len()
    );
    for (line, _) in &none {
        println!("no result (killed by a signal, or never reached): {line}");
    }
    let mut status = 0;
    let mut surviving: BTreeMap<&str, usize> = BTreeMap::new();
    for (line, k) in missed.iter().chain(&timeout).chain(&none) {
        let n = surviving.entry(k.as_str()).or_insert(0);
        *n += 1;
        if *n > ok.get(k).copied().unwrap_or(0) {
            println!("UNLISTED SURVIVOR: {line}");
            status = 1;
        }
    }
    // Stale: the run caught a mutant of that name, and fewer of that name
    // survived than are listed.
    let caught: BTreeSet<&str> = caught.iter().map(|(_, k)| k.as_str()).collect();
    for (s, n) in &ok {
        if caught.contains(s.as_str()) && surviving.get(s.as_str()).copied().unwrap_or(0) < *n {
            println!("stale entry (now caught): {s}");
        }
    }
    Ok(status)
}

fn installed() -> Option<String> {
    let o = Command::new("cargo").args(["mutants", "--version"]).output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).trim().to_string())
}

pub fn main(args: Vec<String>) -> u8 {
    let root = repo();
    let (mut jobs, mut shard, mut out, mut check_dir) = (None, None, None, None);
    let mut excludes: Vec<String> = Vec::new();
    let mut iterate = false;
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        if arg == "--iterate" {
            iterate = true;
            continue;
        }
        let (k, v) = split_flag(&arg);
        let Some(v) = v.or_else(|| it.next()) else {
            eprintln!("error: {k} needs a value\n{USAGE}");
            return 2;
        };
        match k.as_str() {
            "--jobs" => jobs = Some(v),
            "--shard" => shard = Some(v),
            "--exclude" => excludes.push(v),
            "--out" => out = Some(PathBuf::from(v)),
            "--check" => check_dir = Some(PathBuf::from(v)),
            _ => {
                eprintln!("error: unknown argument {k}\n{USAGE}");
                return 2;
            }
        }
    }
    let survivors = match std::fs::read_to_string(root.join(SURVIVORS)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {SURVIVORS}: {e}");
            return 2;
        }
    };
    let dir = match check_dir {
        Some(d) => d,
        None => {
            let Some(v) = installed() else {
                eprintln!("error: cargo-mutants is not installed: cargo install --locked cargo-mutants@{CARGO_MUTANTS}");
                return 2;
            };
            if !v.ends_with(CARGO_MUTANTS) {
                eprintln!("warning: {v}, not {CARGO_MUTANTS}: mutant names and counts may differ from docs/MUTATION_TESTING.md");
            }
            let dir = out.unwrap_or_else(|| root.join("target/mutants"));
            let mut c = Command::new("cargo");
            c.args(["mutants", "--package", "aegisq-policy", "--output"]).arg(&dir).current_dir(&root);
            if let Some(j) = &jobs {
                c.args(["--jobs", j]);
            }
            if let Some(s) = &shard {
                c.args(["--shard", s]);
            }
            // Narrows the configured scope, for example to run one file
            // at a time (cargo-mutants adds `--file` to the configured
            // globs, so a narrower run needs `--exclude`).
            for e in &excludes {
                c.args(["--exclude", e]);
            }
            if iterate {
                c.arg("--iterate");
            }
            match c.status() {
                // 0: all caught; 2: missed; 3: timeouts. 4 is a failing baseline.
                Ok(s) if matches!(s.code(), Some(0 | 2 | 3)) => {}
                Ok(s) if s.code() == Some(4) => {
                    eprintln!("error: cargo mutants exited with {s}: the unmutated tree must pass its tests first");
                    return 1;
                }
                Ok(s) => {
                    eprintln!("error: cargo mutants exited with {s}: the run did not finish (see its log)");
                    return 1;
                }
                Err(e) => {
                    eprintln!("error: cargo mutants: {e}");
                    return 2;
                }
            }
            dir
        }
    };
    match check(&dir, &survivors) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::TempDir;

    fn results(dir: &Path, missed: &[&str], caught: &[&str]) {
        let d = dir.join("mutants.out");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("missed.txt"), missed.join("\n")).unwrap();
        std::fs::write(d.join("caught.txt"), caught.join("\n")).unwrap();
        run_of(dir, &[missed, caught].concat());
    }

    /// The mutants the run set out to test.
    fn run_of(dir: &Path, all: &[&str]) {
        let list: Vec<_> = all.iter().map(|m| serde_json::json!({ "name": m })).collect();
        std::fs::write(dir.join("mutants.out/mutants.json"), serde_json::to_vec(&list).unwrap()).unwrap();
    }

    const A: &str = "crates/x/src/a.rs:10:5: replace f -> bool with true";
    const B: &str = "crates/x/src/a.rs:20:9: replace < with <= in g";

    #[test]
    fn a_survivor_must_be_listed_with_a_reason() {
        let tmp = TempDir::new("mutants-gate");
        results(&tmp.0, &[A], &[B]);
        assert_eq!(check(&tmp.0, "").unwrap(), 1);
        let listed_a = "crates/x/src/a.rs: replace f -> bool with true  # equivalent: f is never read (agent-triaged, unreviewed)\n";
        assert_eq!(check(&tmp.0, listed_a).unwrap(), 0);
        // A line number change does not unlist it.
        results(&tmp.0, &["crates/x/src/a.rs:11:5: replace f -> bool with true"], &[B]);
        assert_eq!(check(&tmp.0, listed_a).unwrap(), 0);
        assert!(check(&tmp.0, "crates/x/src/a.rs: replace f -> bool with true\n").is_err());
        assert!(check(&tmp.0, "crates/x/src/a.rs: replace f -> bool with true  # \n").is_err());
    }

    #[test]
    fn one_entry_covers_one_survivor_of_its_name() {
        // Two `&&` of one function share a description: listing it once
        // must not hide the second one surviving.
        let tmp = TempDir::new("mutants-gate-twice");
        let first = "crates/x/src/a.rs:30:9: replace && with || in h";
        let second = "crates/x/src/a.rs:40:21: replace && with || in h";
        let once = "crates/x/src/a.rs: replace && with || in h  # equivalent (agent-triaged, unreviewed)\n";
        results(&tmp.0, &[first, second], &[]);
        assert_eq!(check(&tmp.0, once).unwrap(), 1);
        assert_eq!(check(&tmp.0, &once.repeat(2)).unwrap(), 0);
        // One of the two caught: the one entry still covers the other.
        results(&tmp.0, &[first], &[second]);
        assert_eq!(check(&tmp.0, once).unwrap(), 0);
    }

    #[test]
    fn a_mutant_without_a_result_is_a_survivor() {
        let tmp = TempDir::new("mutants-gate-none");
        results(&tmp.0, &[], &[B]);
        assert_eq!(check(&tmp.0, "").unwrap(), 0);
        // A was tested, but its test run was killed: it is in no list.
        run_of(&tmp.0, &[A, B]);
        assert_eq!(check(&tmp.0, "").unwrap(), 1);
        let listed_a = "crates/x/src/a.rs: replace f -> bool with true  # exhausts memory (agent-triaged, unreviewed)\n";
        assert_eq!(check(&tmp.0, listed_a).unwrap(), 0);
        // Without the run's own list nothing shows that it was complete.
        std::fs::remove_file(tmp.0.join("mutants.out/mutants.json")).unwrap();
        assert!(check(&tmp.0, "").is_err());
    }

    #[test]
    fn mutant_names_lose_only_their_position() {
        assert_eq!(key(A).as_deref(), Some("crates/x/src/a.rs: replace f -> bool with true"));
        assert_eq!(key("crates/x/src/a.rs:10:5: replace a::b with c"), Some("crates/x/src/a.rs: replace a::b with c".into()));
        assert_eq!(key("no position here"), None);
    }

    #[test]
    fn the_survivors_list_parses() {
        let text = std::fs::read_to_string(repo().join(SURVIVORS)).unwrap();
        listed(&text).unwrap();
    }
}
