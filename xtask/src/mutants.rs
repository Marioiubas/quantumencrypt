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
//! Mutants are matched by file, line, column and description. Several
//! mutants of one function can share a description (two `&&` in one
//! function), and the reason in an entry is about one of them: matched by
//! description alone, a new survivor could take the place of an accepted
//! one unseen (MUT-F2 of the review of 2026-12-23). An edit above an entry
//! therefore moves it, and the entry must be moved too. The list is checked
//! against the source before every run and by a unit test ([`misplaced`]),
//! so a forgotten one is found without a run, and a survivor whose
//! description is listed at another place is reported with that place.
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

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::common::{read_capped, repo, split_flag};

const USAGE: &str = "usage: cargo xtask mutants [--jobs N] [--shard K/N] [--exclude GLOB]... [--out DIR] [--iterate]
       cargo xtask mutants --check DIR";

/// The version the results in docs/MUTATION_TESTING.md were made with.
pub const CARGO_MUTANTS: &str = "27.1.0";
const SURVIVORS: &str = "docs/mutants/survivors.txt";

/// One mutant: `path:line:column: description`, as cargo-mutants prints it
/// and as the survivors list names it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Mutant {
    path: String,
    line: usize,
    column: usize,
    what: String,
}

impl std::fmt::Display for Mutant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}:{}: {}", self.path, self.line, self.column, self.what)
    }
}

pub fn mutant(text: &str) -> Option<Mutant> {
    let mut parts = text.trim_end().splitn(4, ':');
    let (path, l, c, what) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?.trim());
    if path.is_empty() || what.is_empty() {
        return None;
    }
    Some(Mutant { path: path.to_string(), line: l.parse().ok()?, column: c.parse().ok()?, what: what.to_string() })
}

/// What stands at the place of the mutant in the unchanged source: the
/// operator, match guard or match arm that it changes, when its description
/// quotes one. (A replaced function body or a deleted field is not quoted.)
fn original(what: &str) -> Option<&str> {
    if let Some(r) = what.strip_prefix("replace match guard ") {
        return r.rsplit_once(" in ").and_then(|(r, _)| r.rsplit_once(" with ")).map(|(guard, _)| guard);
    }
    if let Some(r) = what.strip_prefix("delete match arm ") {
        return r.rsplit_once(" in ").map(|(arm, _)| arm);
    }
    if what.starts_with("delete ! ") {
        return Some("!");
    }
    let op = what.strip_prefix("replace ")?.split(' ').next()?;
    (!op.contains(|c: char| c.is_alphanumeric() || c == '_')).then_some(op)
}

/// The listed mutants that do not stand in the source under `root` where
/// their entry says.
pub fn misplaced<'a>(root: &Path, entries: impl IntoIterator<Item = &'a Mutant>) -> Vec<&'a Mutant> {
    let stands = |m: &Mutant| {
        let Ok(text) = std::fs::read_to_string(root.join(&m.path)) else { return false };
        let Some(line) = m.line.checked_sub(1).and_then(|n| text.lines().nth(n)) else { return false };
        let at: String = line.chars().skip(m.column.saturating_sub(1)).collect();
        !at.trim().is_empty() && original(&m.what).is_none_or(|o| at.starts_with(o))
    };
    entries.into_iter().filter(|m| !stands(m)).collect()
}

/// The listed survivors: `path:line:column: description  # reason (triaged
/// by ...)` lines; blank lines and lines starting with `#` are comments. An
/// entry without a place or a reason, and one listed twice, are errors.
pub fn listed(text: &str) -> Result<BTreeSet<Mutant>, String> {
    let mut out = BTreeSet::new();
    for (n, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let err = |what: &str| format!("{SURVIVORS}:{}: {what}", n + 1);
        let (name, reason) = t.split_once("  # ").ok_or_else(|| err("no `  # reason`"))?;
        if reason.trim().is_empty() {
            return Err(err("an empty reason"));
        }
        let m = mutant(name).ok_or_else(|| err("not `path:line:column: description`"))?;
        if !out.insert(m) {
            return Err(err("listed twice"));
        }
    }
    Ok(out)
}

/// The mutants in one of cargo-mutants' result lists (`missed.txt`,
/// `timeout.txt`, `caught.txt`).
fn result_lines(dir: &Path, file: &str) -> Result<Vec<Mutant>, String> {
    let p = dir.join("mutants.out").join(file);
    if !p.exists() {
        return Ok(Vec::new());
    }
    let text = String::from_utf8(read_capped(&p, 64 << 20)?).map_err(|e| format!("{}: {e}", p.display()))?;
    text.lines().filter(|l| !l.trim().is_empty()).map(|l| mutant(l).ok_or_else(|| format!("{}: not a mutant: {l}", p.display()))).collect()
}

/// The mutants of the run that are in none of the result lists.
fn without_result(dir: &Path, lists: &[&[Mutant]]) -> Result<Vec<Mutant>, String> {
    let p = dir.join("mutants.out/mutants.json");
    let bad = |e: &dyn std::fmt::Display| format!("{}: {e}", p.display());
    let all: serde_json::Value = serde_json::from_slice(&read_capped(&p, 64 << 20)?).map_err(|e| bad(&e))?;
    let done: BTreeSet<&Mutant> = lists.iter().flat_map(|l| l.iter()).collect();
    let mut out = Vec::new();
    for m in all.as_array().ok_or_else(|| bad(&"not a list"))? {
        let name = m["name"].as_str().ok_or_else(|| bad(&"a mutant without a name"))?;
        let m = mutant(name).ok_or_else(|| bad(&format!("not a mutant: {name}")))?;
        if !done.contains(&m) {
            out.push(m);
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
    for m in &none {
        println!("no result (killed by a signal, or never reached): {m}");
    }
    let mut status = 0;
    for m in missed.iter().chain(&timeout).chain(&none).filter(|m| !ok.contains(m)) {
        println!("UNLISTED SURVIVOR: {m}");
        for e in ok.iter().filter(|e| e.path == m.path && e.what == m.what) {
            println!("  the same change is listed at {}:{}; an entry is about one place only", e.line, e.column);
        }
        status = 1;
    }
    for m in caught.iter().filter(|m| ok.contains(m)) {
        println!("stale entry (now caught): {m}");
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
            // Hours before the run would find it out.
            match listed(&survivors) {
                Ok(entries) => {
                    let moved = misplaced(&root, &entries);
                    if !moved.is_empty() {
                        moved.iter().for_each(|m| eprintln!("error: {SURVIVORS}: the source has something else at {m}"));
                        return 2;
                    }
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    return 2;
                }
            }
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
        let listed_a = format!("{A}  # equivalent: f is never read (agent-triaged, unreviewed)\n");
        assert_eq!(check(&tmp.0, &listed_a).unwrap(), 0);
        // An entry is about one place: the same change elsewhere is another
        // mutant (MUT-F2).
        results(&tmp.0, &["crates/x/src/a.rs:11:5: replace f -> bool with true"], &[B]);
        assert_eq!(check(&tmp.0, &listed_a).unwrap(), 1);
        assert!(check(&tmp.0, &format!("{A}\n")).is_err(), "no reason");
        assert!(check(&tmp.0, &format!("{A}  # \n")).is_err(), "an empty reason");
        assert!(check(&tmp.0, "crates/x/src/a.rs: replace f -> bool with true  # equivalent\n").is_err(), "no place");
        assert!(check(&tmp.0, &listed_a.repeat(2)).is_err(), "listed twice");
    }

    #[test]
    fn an_entry_covers_the_survivor_at_its_place_only() {
        // Two `&&` of one function share a description. The first is accepted;
        // when it is caught and the second survives, nothing may hide that.
        let tmp = TempDir::new("mutants-gate-twice");
        let first = "crates/x/src/a.rs:30:9: replace && with || in h";
        let second = "crates/x/src/a.rs:30:21: replace && with || in h";
        let entry = |m: &str| format!("{m}  # equivalent (agent-triaged, unreviewed)\n");
        results(&tmp.0, &[first, second], &[]);
        assert_eq!(check(&tmp.0, &entry(first)).unwrap(), 1);
        assert_eq!(check(&tmp.0, &(entry(first) + &entry(second))).unwrap(), 0);
        results(&tmp.0, &[first], &[second]);
        assert_eq!(check(&tmp.0, &entry(first)).unwrap(), 0);
        results(&tmp.0, &[second], &[first]);
        assert_eq!(check(&tmp.0, &entry(first)).unwrap(), 1);
    }

    #[test]
    fn an_entry_that_the_source_has_moved_away_from_is_found() {
        let tmp = TempDir::new("mutants-placed");
        std::fs::write(
            tmp.0.join("a.rs"),
            "fn h(a: bool, b: u8) -> bool {\n    match b {\n        2 if a && b < 3 => !a,\n        _ => a,\n    }\n}\n",
        )
        .unwrap();
        for (m, stands) in [
            ("a.rs:3:16: replace && with || in h", true),
            ("a.rs:3:15: replace && with || in h", false),
            ("a.rs:2:16: replace && with || in h", false),
            ("a.rs:3:14: replace match guard a && b < 3 with true in h", true),
            ("a.rs:3:14: replace match guard a || b < 3 with true in h", false),
            ("a.rs:3:28: delete ! in h", true),
            ("a.rs:4:9: delete match arm _ in h", true),
            ("a.rs:3:21: replace < with <= in h", true),
            ("a.rs:2:5: replace h -> bool with true", true),
            ("a.rs:99:5: replace h -> bool with true", false),
            ("b.rs:2:5: replace h -> bool with true", false),
        ] {
            let e = mutant(m).unwrap();
            assert_eq!(misplaced(&tmp.0, [&e]).is_empty(), stands, "{m}");
        }
    }

    #[test]
    fn a_mutant_without_a_result_is_a_survivor() {
        let tmp = TempDir::new("mutants-gate-none");
        results(&tmp.0, &[], &[B]);
        assert_eq!(check(&tmp.0, "").unwrap(), 0);
        // A was tested, but its test run was killed: it is in no list.
        run_of(&tmp.0, &[A, B]);
        assert_eq!(check(&tmp.0, "").unwrap(), 1);
        let listed_a = format!("{A}  # exhausts memory (agent-triaged, unreviewed)\n");
        assert_eq!(check(&tmp.0, &listed_a).unwrap(), 0);
        // Without the run's own list nothing shows that it was complete.
        std::fs::remove_file(tmp.0.join("mutants.out/mutants.json")).unwrap();
        assert!(check(&tmp.0, "").is_err());
    }

    #[test]
    fn mutants_are_read_with_their_place() {
        let m = mutant("crates/x/src/a.rs:10:5: replace a::b with c").unwrap();
        assert_eq!((m.path.as_str(), m.line, m.column, m.what.as_str()), ("crates/x/src/a.rs", 10, 5, "replace a::b with c"));
        assert_eq!(m.to_string(), "crates/x/src/a.rs:10:5: replace a::b with c");
        for bad in ["no position here", "crates/x/src/a.rs: replace a::b with c", "a.rs:10:5:", "a.rs:x:5: y"] {
            assert_eq!(mutant(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_survivors_list_parses_and_every_entry_stands_in_the_source() {
        let text = std::fs::read_to_string(repo().join(SURVIVORS)).unwrap();
        let entries = listed(&text).unwrap();
        let moved: Vec<String> = misplaced(&repo(), &entries).iter().map(|m| m.to_string()).collect();
        assert!(moved.is_empty(), "the source moved: check that each reason still holds, and correct the line and column of {moved:#?}");
    }
}
